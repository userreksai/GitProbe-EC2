"""Read-only HK pilot. Uses the existing 04 certificate and profile, not an access key."""
import json, sys, os, secrets, logging, re
from pathlib import Path
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from fastapi import FastAPI, Request, Response, HTTPException
from policy import require, Denied, inventory, check_policy, digest, matches
from live_options import read_options

ACCOUNT="111122223333"
REGION="ap-east-1"
ROLE="example-query-role"
NAME="example-pilot-vpc"
CIDR="192.0.2.0/24"
CANONICAL="099720109477"
AWS=Config(connect_timeout=4,read_timeout=10,retries={"max_attempts":1})
HERE=Path(__file__).resolve().parent
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)

def log(*args):
    print(*args,file=sys.stderr,flush=True)

def ask(prompt):
    log(prompt)
    answer=input().strip()
    require(answer,"不能留空")
    return answer

def connect():
    s=boto3.Session(profile_name="query",region_name=REGION)
    who=s.client("sts",config=AWS).get_caller_identity()
    require(who["Account"]==ACCOUNT and who["Arn"].startswith(f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/"),"账号或角色不匹配")
    return s.client("ec2",config=AWS)

def vpc(ec2):
    rows=ec2.describe_vpcs(Filters=[{"Name":"owner-id","Values":[ACCOUNT]},{"Name":"tag:Name","Values":[NAME]}])["Vpcs"]
    ok=[x for x in rows if x["OwnerId"]==ACCOUNT and not x["IsDefault"] and x["CidrBlock"]==CIDR
        and x["State"]=="available" and any(t["Key"]=="Name" and t["Value"]==NAME for t in x.get("Tags",[]))]
    require(len(ok)==1,"没有唯一匹配的香港实验 VPC，请复核 05")
    return ok[0]["VpcId"]

def report_aws_error(exc,operation=None):
    """Only report known categories. AWS messages can contain identity and session data."""
    err=exc.response.get("Error",{})
    code=err.get("Code","Unknown")
    op=operation or exc.operation_name
    if not matches(r"[A-Za-z0-9_.-]{1,80}",code):
        code="Unknown"
    if not matches(r"[A-Za-z0-9]{1,64}",op):
        op="Unknown"
    label=("ec2:" if op.startswith("Describe") else "sts:" if op=="GetCallerIdentity" else "")+op
    log("FAIL",label,code)
    if code not in ("UnauthorizedOperation","Client.UnauthorizedOperation","AccessDenied","AccessDeniedException"):
        return
    msg=str(err.get("Message","")).lower()
    for marker,category in (("service control policy","SCP"),("permissions boundary","PermissionsBoundary"),
                            ("session policy","SessionPolicy"),("vpc endpoint policy","EndpointPolicy"),
                            ("identity-based policy","IdentityPolicy")):
        if marker in msg:
            log("AWS policy hint:",category)
            break
    if "explicit deny" in msg:
        log("AWS explicit deny。请管理员核对拒绝规则，添加 Allow 不能覆盖显式拒绝。")
    if op=="DescribeVpcs":
        log("05 查询被拒绝。请核对查询角色的 ec2:DescribeVpcs、区域条件和会话限制。")
        log("六项增量不含此权限。完整七项只读策略可用 sudo cat /var/lib/gitprobe-hk06/05-06-query-read.json 查看。")
    elif op.startswith("Describe"):
        log("06 增量权限参考 sudo cat /var/lib/gitprobe-hk06/06-query-extra.json")

def diagnose():
    ec2=connect()
    log("OK sts:GetCallerIdentity，实际账号和角色与 05 一致。")
    vpc(ec2)
    log("OK ec2:DescribeVpcs，匹配到唯一实验 VPC。")

def discover(ec2):
    vid=vpc(ec2)
    log("OK STS / DescribeVpcs",REGION,NAME,vid,CIDR)
    f=[{"Name":"vpc-id","Values":[vid]}]
    types=["t3.micro","t3.small"]
    tf=[{"Name":"instance-type","Values":types}]
    calls=[
        ("DescribeSubnets",lambda:[(s["SubnetId"],s["AvailabilityZone"],s["CidrBlock"],"自动公网="+str(s["MapPublicIpOnLaunch"]),"剩余 IP="+str(s["AvailableIpAddressCount"])) for s in ec2.describe_subnets(Filters=f)["Subnets"]]),
        ("DescribeSecurityGroups",lambda:[(g["GroupId"],g["GroupName"]) for g in ec2.describe_security_groups(Filters=f)["SecurityGroups"]]),
        ("DescribeKeyPairs",lambda:[(k["KeyName"],k["KeyType"] if "KeyType" in k else "") for k in ec2.describe_key_pairs()["KeyPairs"]]),
        ("DescribeInstanceTypes",lambda:[(x["InstanceType"],x["ProcessorInfo"]["SupportedArchitectures"]) for x in ec2.describe_instance_types(InstanceTypes=types)["InstanceTypes"]]),
        ("DescribeInstanceTypeOfferings",lambda:[(x["InstanceType"],x["Location"]) for pg in ec2.get_paginator("describe_instance_type_offerings").paginate(LocationType="availability-zone",Filters=tf) for x in pg["InstanceTypeOfferings"]]),
        ("DescribeImages",lambda:sorted([(im["CreationDate"],im["ImageId"],im["Name"]) for im in ec2.describe_images(Owners=[CANONICAL],Filters=[
            {"Name":"name","Values":["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]},
            {"Name":"state","Values":["available"]}])["Images"]],reverse=True)[:5])]
    failed=[]
    for name,fn in calls:
        try:
            rows=fn()
            log("OK ec2:"+name, len(rows) if rows else "0 条，权限可用但没有候选")
            for row in rows[:60]:
                log(" ",json.dumps(row,ensure_ascii=False))
            if len(rows)>60:
                log("只显示前 60 个")
        except ClientError as e:
            failed.append(name)
            report_aws_error(e,name)
    require(not failed,"请按失败的 API 核对错误码、权限和区域")
    log("以上是原实验 VPC 的权限检查样例。06 将实时读取香港账号内所有可用 VPC，无需填写资源 ID。")

def prepare(ec2):
    vid=vpc(ec2)
    c=json.loads((HERE/"catalog.example.json").read_text(encoding="utf8"))
    p=c["targets"][0]["policy"]
    log("香港试点",vid,"只写本地目录，AWS 调用只读。")
    ami=ask("输入经核准的 Ubuntu 24.04 x86_64 AMI ID（从 discover 结果选择）")
    require(matches(r"ami-[a-f0-9]{17}",ami),"AMI ID 格式错误")
    im=ec2.describe_images(ImageIds=[ami])["Images"][0]
    require(im["OwnerId"]==CANONICAL and im["Architecture"]=="x86_64" and im["Name"].startswith(
            "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-"),"AMI 发行者、名称或架构不符")
    p["images"]={ami:{"owner":CANONICAL,"label":"Ubuntu 24.04 LTS"}}
    p["keys"]=[ask("输入现有密钥对名称 KeyName，勿输入私钥")]
    subs=ask("输入已审核的私有子网 ID，多个用空格分隔").split()
    groups=ask("输入已审核的现有安全组 ID，多个用空格分隔").split()
    p["networks"]={vid:dict(label=NAME,subnets=subs,groups=groups)}
    p["users"]=[ask("输入首位正式申请人标识，例如 ops.hk。使用字母、数字、点、@、短横线或下划线")]
    check_policy(p)
    options=inventory(ec2,p)
    n=options["networks"][0]
    require(set(subs)=={s["id"] for s in n["subnets"]} and set(groups)=={g["id"] for g in n["groups"]},
            "包含不符合策略的子网或安全组，未生成文件")
    log("OK 目录检查通过",p["id"],"policy SHA256",digest(p))
    print(json.dumps(c,ensure_ascii=False,indent=2))

def resolve(ec2,config):
    candidates=[t["policy"] for t in config["targets"] if t["policy"]["id"]=="hk-test"]
    require(len(candidates)==1,"试点目标不唯一")
    p=candidates[0]
    require(p["account"]==ACCOUNT and p["region"]==REGION and list(p["networks"])==[vpc(ec2)],"目标不是指定的香港实验 VPC")
    return {"target":{k:p[k] for k in ("id","app","environment","site","region","account")},
            "options":inventory(ec2,p)}

@app.get("/api/v1/ec2/options")
def options(request:Request,response:Response):
    keys=request.headers.getlist("x-api-key")
    key=(Path(os.environ["CREDENTIALS_DIRECTORY"])/"api.key").read_bytes().strip()
    if len(keys)!=1 or not re.fullmatch(rb"[a-f0-9]{64}",key) or not secrets.compare_digest(keys[0].encode(),key):
        raise HTTPException(401,"Unauthorized")
    if request.query_params:
        raise HTTPException(400,"No query parameters")
    response.headers["Cache-Control"]="no-store"
    try:
        ec2=connect()
        if os.environ.get("GP_OPTIONS_SCOPE")=="account-readonly":
            return read_options(ec2,ACCOUNT,REGION,vpc(ec2))
        return resolve(ec2,json.loads((HERE/"catalog.json").read_text(encoding="utf-8-sig")))
    except Denied as exc:
        raise HTTPException(409,str(exc)) from None
    except Exception as exc:
        logging.getLogger("uvicorn.error").warning("Lookup error %s %s",getattr(exc,"operation_name","STS/helper"),exc.response["Error"]["Code"] if isinstance(exc,ClientError) else type(exc).__name__)
        raise HTTPException(503,"Check gitprobe-options-hk logs") from None

if __name__=="__main__":
    try:
        if sys.argv[1]=="diagnose": diagnose()
        elif sys.argv[1]=="discover": discover(connect())
        elif sys.argv[1]=="prepare": prepare(connect())
        else: raise Denied("diagnose / discover / prepare")
    except (KeyboardInterrupt,EOFError):
        sys.exit("已取消，未提交任何 AWS 变更")
    except Denied as e:
        sys.exit("STOP "+str(e))
    except ClientError as e:
        report_aws_error(e)
        sys.exit(1)
    except Exception as e:
        sys.exit("STOP "+type(e).__name__+" 请核查 04 查询证书、05 测试、区域、权限及输入。")
