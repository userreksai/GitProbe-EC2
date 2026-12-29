"""Keep the external 8890 entry. Only a prepared, policy-preserving CE plan may switch."""
import argparse
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, ProxyHandler, build_opener

import ops
import setup_session as session
import upgrade_appsmith as up
from upgrade_appsmith import require

COMPOSE = Path(session.COMPOSE)
DOCKER = ["docker", "compose", "-f", str(COMPOSE)]
FRONT = "gitprobe-entry-8890"
LABEL = "org.gitprobe.entry"
BACKUP = Path("/var/backups/gitprobe-entry-8890")
ACTIVE = BACKUP/"active"
PORT, INNER = 8890, 18890
# A cold Appsmith start on this host takes about five minutes.
STARTUP_TIMEOUT = 900


def run(*cmd, timeout=60, stdin=None, detach=False):
    result = subprocess.run(cmd, input=stdin, text=True, timeout=timeout, start_new_session=detach,
                            stdout=subprocess.PIPE, check=True)
    return result.stdout.strip()


def listen_addresses(rows):
    hosts = []
    for binding in rows:
        require(binding["HostPort"] == str(PORT), "Appsmith 必须只映射到 8890")
        addr = binding["HostIp"]
        require(addr in ("127.0.0.1","0.0.0.0","::"), "非标准绑定地址，拒绝扩大监听范围")
        hosts.append("[" + addr + "]" if ":" in addr else addr)
    require(len(hosts)==len(set(hosts)) and any(h in hosts for h in ("0.0.0.0","127.0.0.1")),
            "无法确认原 IPv4 端口")
    return hosts


def move_port(data):
    # Only rewrite one literal mapping, never the image, volumes or other project data.
    pattern = rb'(?m)^([ \t]*-[ \t]*["\x27]?)(?:(?:127\.0\.0\.1|0\.0\.0\.0):)?8890:80(["\x27]?[ \t]*(?:#.*)?\r?)$'
    changed, n = re.subn(pattern, rb'\g<1>127.0.0.1:18890:80\g<2>', data)
    require(n == 1, "未匹配唯一的 8890:80 标准 Compose 映射，未修改任何端口")
    return changed


def bind_loopback(sock,port):
    try:
        sock.bind(("127.0.0.1",port))
    except OSError as exc:
        target=f"Appsmith 内部端口 127.0.0.1:{port}" if port else "127.0.0.1 旁路临时端口"
        raise RuntimeError(f"{target} 无法绑定，尚未切换 8890。{exc}") from exc
    return sock.getsockname()[1]


def config(hosts,origin,probe=None):
    site = origin.split("://",1)[1]
    require(re.fullmatch("[A-Za-z0-9.-]+(?::[0-9]+)?",site), "域名无效")
    listens = " ".join(f"listen {ip}:{PORT};" for ip in hosts)
    if probe:
        port,marker=probe
        require(1024<=port<=65535 and re.fullmatch("[a-z0-9_-]+",marker),"旁路参数无效")
        listens = f"listen 127.0.0.1:{port}; add_header X-GitProbe-Probe {marker} always;"
    return ("""worker_processes 1;
pid /tmp/nginx.pid;
error_log stderr crit;
events { worker_connections 2048; }
http {
    access_log off;
    server_tokens off;
    client_body_temp_path /tmp/body;
    proxy_temp_path /tmp/proxy;
    fastcgi_temp_path /tmp/fcgi;
    uwsgi_temp_path /tmp/uwsgi;
    scgi_temp_path /tmp/scgi;
    map $http_upgrade $connection_upgrade { default upgrade; '' close; }
    server {
        LISTEN
        client_max_body_size 150m;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_redirect off;
        location ^~ /gitprobe-ec2/ {
            proxy_pass http://127.0.0.1:9182;
            proxy_set_header Host DOMAIN;
            proxy_set_header Cookie "SESSION=$cookie_SESSION";
            proxy_set_header Authorization "";
            proxy_set_header Connection "";
            proxy_cache off;
            proxy_read_timeout 120s;
            client_max_body_size 16k;
        }
        location / {
            proxy_pass http://127.0.0.1:UPSTREAM;
            proxy_set_header Host $http_host;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_read_timeout 3600s;
        }
    }
}
""".replace("LISTEN",listens).replace("UPSTREAM",str(PORT if probe else INNER))
       .replace("DOMAIN",site))


def fetch(port,path,origin,ui=False):
    headers={"Host":origin.split("://",1)[1]}
    if ui:
        headers["X-GitProbe-UI"]="ec2"
    req=Request(f"http://127.0.0.1:{port}"+path,headers=headers)
    try:
        response=build_opener(ProxyHandler({}),up.LocalOnly()).open(req,timeout=4)
    except HTTPError as exc:
        response=exc
    with response:
        return response.status, response.headers, response.read(2_000_000)


def wait_health(port,origin,timeout=180):
    start=time.monotonic()
    end=start+timeout
    next_report=start
    last="尚无响应"
    while time.monotonic()<end:
        try:
            code,h,body=fetch(port,"/api/v1/health",origin)
            last=f"HTTP {code}" if code!=200 else "HTTP 200，健康接口未返回 JSON 对象"
            if code==200 and "json" in h.get("Content-Type","").lower() and isinstance(json.loads(body),dict):
                if timeout>=60:
                    print(f"OK Appsmith {port} 健康接口已就绪，等待 {int(time.monotonic()-start)} 秒",flush=True)
                return
        except (ValueError,OSError,HTTPException) as exc:
            last=type(exc).__name__
        now=time.monotonic()
        if now>=next_report:
            print(f"等待 Appsmith {port} 就绪，已等待 {int(now-start)}/{timeout} 秒，最近结果 {last}",flush=True)
            next_report=now+15
        time.sleep(2)
    raise RuntimeError(f"Appsmith 健康检查超时，端口 {port}，最近结果 {last}")


def check_routes(port,origin,live,probe_id=None):
    wait_health(port,origin,25)
    code,h,body=fetch(port,"/",origin)
    if not live:
        require(probe_id and h.get("X-GitProbe-Probe")==probe_id,
                f"127.0.0.1:{port} 未响应本次旁路标识，停止切换")
    require(code==200 and b"<html" in body.lower(),"Appsmith 首页无效")
    code,h,body=fetch(port,"/gitprobe-ec2/",origin)
    if not live:
        require(code==404 and "json" in h.get("Content-Type","").lower(),"无法确认旧 FastAPI 路径")
        return
    require(code==200 and b'id="request"' in body and b'id="token"' not in body and
            "frame-ancestors 'self'" in h.get("Content-Security-Policy",""),"会话表单检查失败")
    code,_,_=fetch(port,"/gitprobe-ec2/api/v2/targets",origin,True)
    require(code==401,"匿名申请请求必须返回 401")


def paths():
    return {"catalog.json":up.CFG, "compose.yaml":COMPOSE, **{name:up.APP/name for name in up.BASE}}


def read_all():
    files=paths()
    require(all(p.is_file() and not p.is_symlink() for p in files.values()),"原安装目录有异常")
    return {k:p.read_bytes() for k,p in files.items()}


def make_candidate(old,plan):
    before={k:v for k,v in old.items() if k!="compose.yaml"}
    require(plan["before"]==up.hashes(before),"准备计划后文件有变化，重新执行 --prepare")
    new={k:(up.HERE/k).read_bytes() for k in up.BASE}
    require(up.hashes(new)==plan["files"],"准备计划后代码有变化，请重新 --prepare")
    cfg=plan["cfg"]
    sc=cfg["appsmith_session"]
    prior=json.loads(old["catalog.json"].decode("utf-8-sig"))
    require("appsmith_session" not in prior and sc["port"]==PORT and sc["users"],"需基于原 8890 单入口安装准备")
    require(not plan["changed"] and [x["policy"] for x in prior["targets"]]==[x["policy"] for x in cfg["targets"]],
            "本次只切换入口，请先用已有授权标识准备，不同时更改 AWS 策略")
    require(cfg["repo"]==prior["repo"] and len(sc["users"])==len(set(sc["users"].values())),
            "请核对仓库及账号授权")
    sc["port"]=INNER
    new["catalog.json"]=(json.dumps(cfg,ensure_ascii=False,indent=2)+"\n").encode()
    new["compose.yaml"]=move_port(old["compose.yaml"])
    return new,sc["origin"]


def check_stack(old,new):
    require(session.docker_port()==PORT,"请核对原 Appsmith 映射")
    cid=run(*DOCKER,"ps","-q","appsmith")
    require(bool(re.fullmatch("[0-9a-f]{12,64}",cid)),"需要一个正在运行的 Appsmith 容器")
    ports=json.loads(run("docker","inspect","--format","{{json .NetworkSettings.Ports}}",cid))
    hosts=listen_addresses(ports.get("80/tcp") or [])
    mounts=json.loads(run("docker","inspect","--format","{{json .Mounts}}",cid))
    require(any(x["Type"]=="bind" and x["Destination"]=="/appsmith-stacks" and
                Path(x["Source"]).resolve()==(COMPOSE.parent/"stacks").resolve() for x in mounts),
            "未确认原 Appsmith 持久化目录，禁止重建")
    current=json.loads(run(*DOCKER,"config","--format","json"))
    candidate=json.loads(run("docker","compose","--project-directory",str(COMPOSE.parent),
                             "-f","-","config","--format","json",stdin=new["compose.yaml"].decode()))
    for doc in [current,candidate]:
        a=doc["services"]["appsmith"]
        require(len(a["ports"])==1 and "/appsmith-stacks" in [v["target"] for v in a["volumes"]],
                "非标准端口或存储配置，禁止重建")
    a=current["services"]["appsmith"]
    b=candidate["services"]["appsmith"]
    binding=b.pop("ports")[0]
    a.pop("ports")
    require(binding["host_ip"]=="127.0.0.1" and int(binding["published"])==INNER and
            int(binding["target"])==80 and a==b,"候选配置只允许变更一个端口")
    same_image=run("docker","inspect","--format","{{.Image}}",cid)
    require(same_image==run("docker","image","inspect","--format","{{.Id}}",a["image"]),
            "容器和 Compose 镜像不一致，拒绝升级 Appsmith 镜像")
    # Detect local configuration drift before recreating the service.
    expected=run(*DOCKER,"config","--hash","appsmith").split()[-1]
    actual=run("docker","inspect","--format",'{{index .Config.Labels "com.docker.compose.config-hash"}}',cid)
    require(actual==expected,"运行中容器与 compose.yaml 不一致，先核对现有变更")
    up.verify({k:v for k,v in old.items() if k!="compose.yaml"})
    return hosts


def exists(name):
    return name in run("docker","ps","-a","--format","{{.Names}}").splitlines()


def remove_own(name,marker):
    if not exists(name):
        return
    label=run("docker","inspect","--format",'{{index .Config.Labels "'+LABEL+'"}}',name)
    require(label==marker,"同名容器的归属不匹配，拒绝删除")
    run("docker","rm","-f",name)


def nginx(file,image,marker,name=None):
    args=["docker","run","--pull","never","--network","host","--read-only","--cap-drop","ALL",
          "--security-opt","no-new-privileges","--user","101:101","--label",LABEL+"="+marker,
          "--tmpfs","/tmp:rw,noexec,nosuid,size=32m,mode=1777",
          "--mount","type=bind,source="+str(file)+",target=/etc/nginx/nginx.conf,readonly",
          "--entrypoint","nginx"]
    if name:
        args.extend(["-d","--name",name])
        if name==FRONT:
            args.extend(["--restart","unless-stopped"])
        run(*args,image,"-e","stderr","-g","daemon off;")
    else:
        run(*args,"--rm",image,"-e","stderr","-t")


def prepare(directory,old,new,origin,image):
    for unit in (up.SERVICE,"gitprobe-ec2-upload.service"):
        run("systemctl","is-active","--quiet",unit)
    require(not exists(FRONT),"已有入口容器，请核对状态")
    hosts=check_stack(old,new)
    require(image and not image.startswith("-"),"请指定可信的 Nginx 镜像")
    image_id=run("docker","image","inspect","--format","{{.Id}}",image)
    require(re.fullmatch(r"sha256:[0-9a-f]{64}",image_id),"请先准备 Nginx 镜像")
    print("使用本机镜像",image_id,"监听地址",hosts,flush=True)
    front=directory/"front.conf"
    probe=directory/"probe.conf"
    # --check and --switch can run back-to-back. Never depend on an old probe
    # port leaving TIME_WAIT. Reserve the candidate until handing it to Nginx.
    with socket.socket() as inner, socket.socket() as candidate:
        bind_loopback(inner,INNER)
        port=bind_loopback(candidate,0)
        print(f"旁路预检 127.0.0.1:{port}，Appsmith 内部端口 {INNER}",flush=True)
        for path,params in [(front,None),(probe,(port,directory.name))]:
            path.write_text(config(hosts,origin,params),encoding="utf8")
            path.chmod(0o644)
            nginx(path,image_id,directory.name)
    name=FRONT+"-probe-"+directory.name
    try:
        nginx(probe,image_id,directory.name,name)
        check_routes(port,origin,False,probe_id=directory.name)
    finally:
        remove_own(name,directory.name)
    print("OK 旁路验证，通过临时回环入口访问 Appsmith 和原 API。目标",origin+"/gitprobe-ec2/",flush=True)
    return image_id


def recreate():
    print("正在更新 Appsmith 容器，容器启动后还需等待内部服务就绪。",flush=True)
    # Detached from the terminal so Ctrl+C cannot stop Compose halfway through a recreate.
    run(*DOCKER,"up","-d","--no-deps","--pull","never","appsmith",timeout=600,detach=True)


def backup_files(directory):
    manifest=json.loads((directory/"manifest.json").read_bytes())
    old={k:(directory/k).read_bytes() for k in paths()}
    require(up.hashes(old)==manifest["before"],"备份文件已变化，请人工核对")
    return manifest,old


def finish_rollback(directory,check_only=False):
    """Verify a late recovery without restarting any service or writing configuration."""
    manifest,old=backup_files(directory)
    require(read_all()==old,"当前文件与回滚前保存的原配置不一致，保留记录")
    require(not exists(FRONT),"入口容器仍存在，无法确认已回滚")
    wait_health(PORT,manifest["origin"],15)
    require(session.docker_port()==PORT,"Appsmith 尚未直接映射到 8890")
    up.verify({k:v for k,v in old.items() if k!="compose.yaml"})
    require(read_all()==old and not exists(FRONT) and ACTIVE.read_text(encoding="ascii")==directory.name,
            "核验期间配置或入口状态已变化，保留记录")
    print("OK 原配置、Appsmith 8890 和申请服务 9182 已核验。")
    if check_only:
        print("回滚待确认，运行 sudo python3 -B switch_portal.py --finish-rollback 完成核验。")
        return
    ACTIVE.unlink()
    print("OK 已结束回滚，未重启服务。保留备份",directory)


def restore(directory):
    manifest,old=backup_files(directory)
    current=up.hashes(read_all())
    require(all(v in (manifest["before"][k],manifest["after"][k]) for k,v in current.items()),
            "检测到切换后另有配置修改，拒绝覆盖。请核对备份 "+str(directory))
    remove_own(FRONT,directory.name)
    up.put(COMPOSE,old["compose.yaml"])
    recreate()
    data={k:v for k,v in old.items() if k!="compose.yaml"}
    up.install(paths(),data)
    wait_health(PORT,manifest["origin"],STARTUP_TIMEOUT)
    require(session.docker_port()==PORT,"原端口恢复检查失败")
    ACTIVE.unlink(missing_ok=True)
    print("已恢复原 Compose、8890、9182 和原授权配置。未更改业务数据。")


def switch(directory,old,new,origin,image):
    require(read_all()==old,"预检期间配置发生变化，停止切换")
    for name,data in old.items():
        (directory/name).write_bytes(data)
    info=dict(before=up.hashes(old),after=up.hashes(new),origin=origin,image=image)
    (directory/"manifest.json").write_text(json.dumps(info),encoding="utf8")
    ACTIVE.write_text(directory.name,encoding="ascii")
    print("备份",directory,"回滚命令 sudo python3 -B switch_portal.py --rollback",flush=True)
    try:
        up.put(COMPOSE,new["compose.yaml"])
        recreate()
        # Restore the external listener before waiting for the Appsmith JVM to start.
        nginx(directory/"front.conf",image,directory.name,FRONT)
        wait_health(INNER,origin,STARTUP_TIMEOUT)
        require(session.docker_port()==INNER,"内部 Appsmith 端口检查失败")
        wait_health(PORT,origin,20)
        up.install(paths(),{k:v for k,v in new.items() if k!="compose.yaml"})
        check_routes(PORT,origin,True)
    except (Exception,KeyboardInterrupt) as exc:
        reason="收到中断信号" if isinstance(exc,KeyboardInterrupt) else str(exc) or type(exc).__name__
        with ops.shield():
            print("切换未通过，开始恢复原服务，期间忽略 Ctrl+C。原因",reason,flush=True)
            try:
                restore(directory)
            except (Exception,KeyboardInterrupt):
                print("回滚未确认，保留备份",directory,"。先运行 --status，原服务恢复后可用 --finish-rollback 核验。",flush=True)
                raise
        if isinstance(exc,KeyboardInterrupt):
            raise SystemExit("切换已中断，原服务已恢复。") from None
        raise
    print("OK 已验证 8890 上的原站首页、健康接口、内嵌表单和未登录拦截。请通过原域名验证登录。")
    print("Ec2Request URL",origin+"/gitprobe-ec2/")


def main():
    import fcntl
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check",action="store_true")
    mode.add_argument("--switch",action="store_true")
    mode.add_argument("--rollback",action="store_true")
    mode.add_argument("--finish-rollback",action="store_true",help="仅核验已还原的配置和服务，成功后结束回滚记录，不重启服务")
    mode.add_argument("--status",action="store_true")
    parser.add_argument("--image",default="nginx:stable-alpine")
    parser.add_argument("--target",help="只有一个已启用目标时可省略")
    args=parser.parse_args()
    require(os.geteuid()==0,"请使用 sudo python3 -B")
    os.umask(0o077)
    BACKUP.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(not BACKUP.is_symlink() and BACKUP.stat().st_uid==0 and not BACKUP.stat().st_mode & 0o077,
            "请核对备份目录权限")
    with ops.exclusive(), (BACKUP/"lock").open("a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("已有入口操作正在运行，请查看原进程的进度，勿重复切换") from None
        if args.status and not ACTIVE.exists():
            require(not exists(FRONT) and session.docker_port()==PORT,"无切换记录，当前入口与原 8890 映射不符")
            print("OK Appsmith 直接监听 8890，无在用切换记录。")
            return
        if args.rollback or args.status or args.finish_rollback:
            require(ACTIVE.is_file(),"没有本工具记录的在用切换")
            marker=ACTIVE.read_text(encoding="ascii")
            require(re.fullmatch("entry-[a-z0-9_]+",marker),"备份编号无效")
            directory=BACKUP/marker
            require(not directory.is_symlink(),"备份目录异常")
            if args.rollback:
                with ops.shield():
                    restore(directory)
                return
            if args.finish_rollback:
                finish_rollback(directory)
                return
            front=exists(FRONT)
            print("备份",directory,"前置容器",front,flush=True)
            if not front:
                finish_rollback(directory,check_only=True)
                return
            port=session.docker_port()
            print("Appsmith 端口",port)
            require(port==INNER,"前置容器存在，但 Appsmith 端口未切换到 18890")
            check_routes(PORT,json.loads((directory/"manifest.json").read_bytes())["origin"],True)
            print("OK 本机 8890 和表单通过")
            return
        require(not ACTIVE.exists(),"已有切换记录，请先 --status 或 --rollback")
        old=read_all()
        alias=session.select(json.loads(old["catalog.json"].decode("utf-8-sig")),args.target)
        saved=session.stage(alias)/"plan.json"
        require(saved.is_file(),"先运行 setup_session.py --prepare 并确认成功")
        plan=json.loads(saved.read_bytes())
        require(plan["bind"]==session.bind(plan["cfg"],alias),"计划不属于目标 "+alias+"，请重新 --prepare")
        new,origin=make_candidate(old,plan)
        if args.check:
            with tempfile.TemporaryDirectory(prefix="test-",dir=BACKUP) as tmp:
                prepare(Path(tmp),old,new,origin,args.image)
            print("预检完成，未重启现有服务，未替换 8890")
            return
        def interrupted(*_):
            raise KeyboardInterrupt()
        signal.signal(signal.SIGHUP,interrupted)
        signal.signal(signal.SIGTERM,interrupted)
        directory=Path(tempfile.mkdtemp(prefix="entry-",dir=BACKUP))
        image=prepare(directory,old,new,origin,args.image)
        switch(directory,old,new,origin,image)


if __name__=="__main__":
    try:
        main()
    except (OSError,KeyError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        raise SystemExit("STOP "+str(exc))
