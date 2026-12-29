"""Run in AWS CloudShell of a target account. Creates or updates its EC2 pipeline stack, then checks it.

Same command everywhere:  python3 onboard.py --site 'LINE'
An existing GitProbe stack keeps its policy and parameters, so --site is only needed for new accounts.
Uses the signed-in administrator. Creates no access keys and never approves or starts a request.
"""
import argparse, base64, io, json, sys, time, zipfile
import boto3
from botocore.exceptions import BotoCoreError, ClientError, WaiterError
import live_options, prepare_catalog as pc, stack
from admin import pack, unpack
from policy import Denied, check_policy, digest, encode, inventory, matches, require

DONE=("CREATE_COMPLETE","UPDATE_COMPLETE","UPDATE_ROLLBACK_COMPLETE")
DEFAULT="gitprobe-ec2"


def outputs(s):
    return {o["OutputKey"]:o["OutputValue"] for o in s.get("Outputs",[])}


def parameters(s):
    return {p["ParameterKey"]:p["ParameterValue"] for p in s.get("Parameters",[])}


def find(cfn,name):
    """The GitProbe EC2 stack of this account and region, or None."""
    rows=[]
    for page in cfn.get_paginator("describe_stacks").paginate():
        rows.extend(s for s in page["Stacks"] if (s["StackName"]==name if name else s["StackName"].startswith(DEFAULT))
                    and {"PolicyHash","Pipeline","Inbox"}<=set(outputs(s)))
    require(len(rows)<=1,"找到多个 GitProbe 堆栈，请用 --stack 指定 "+" ".join(s["StackName"] for s in rows))
    if not rows:
        return None
    s=rows[0]
    if "QueryAnchorId" not in outputs(s):
        # Stack from before anchors were outputs.
        s["Outputs"].extend(dict(OutputKey=k,OutputValue=parameters(s)[k]) for k in ("QueryAnchorId","UploadAnchorId"))
    return s


def leftover(cfn,name):
    """A stack that never finished has no outputs, so find() does not return it."""
    try:
        status=cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
    except ClientError as e:
        if e.response["Error"]["Code"]=="ValidationError":
            return
        raise
    if status=="REVIEW_IN_PROGRESS":
        # Only an unexecuted change set. CREATE is still valid.
        return
    if status.endswith("_IN_PROGRESS"):
        raise Denied("堆栈 "+name+" 正在处理 "+status+"，请等它结束后再执行")
    if status in ("ROLLBACK_COMPLETE","ROLLBACK_FAILED","CREATE_FAILED","DELETE_FAILED"):
        raise Denied("堆栈 "+name+" 上次创建失败 "+status+"。请在 CloudFormation 事件中查看原因并处理，确认其中没有可用资源后删除此堆栈，"
                     "再执行同一条命令。失败时留下的空存储桶可在核对后删除")
    raise Denied("堆栈 "+name+" 已存在 "+status+"，但不是 GitProbe 堆栈，请用 --stack 指定其他名称")


def saved_policy(cfn,s):
    """Read the reviewed policy back from the running template, so an update cannot change it."""
    body=cfn.get_template(StackName=s["StackName"],TemplateStage="Original")["TemplateBody"]
    if isinstance(body,str):
        body=json.loads(body)
    commands=json.loads(body["Resources"]["Plan"]["Properties"]["Source"]["BuildSpec"])["phases"]["build"]["commands"]
    data=next(c for c in commands if c.endswith("base64 -d > trusted.zip")).split()[1]
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(data))) as z:
        p=json.loads(z.read("policy.json"))
    check_policy(p)
    require(digest(p)==outputs(s)["PolicyHash"],"堆栈策略与 PolicyHash 不一致，请人工核对")
    return p


def owners(ec2,ids):
    out={}
    for i in range(0,len(ids),100):
        for x in ec2.describe_images(ImageIds=ids[i:i+100])["Images"]:
            if len(x.get("BlockDeviceMappings",[]))==1:
                out[x["ImageId"]]=x["OwnerId"]
    return out


def ask(value,text,pattern):
    value=value or input(text+" ").strip()
    require(matches(pattern,value),text+"格式不正确")
    return value


def choose_policy(ec2,account,region,args,base=None):
    """Administrator picks the allowed resources. The result is checked with the production rules."""
    if base is None:
        alias=ask(args.id,"目标标识，例如 jp-prod",r"[a-z][a-z0-9-]{0,30}")
        env=ask(args.env,"环境 test 或 prod","test|prod")
        users=ask(args.users,"申请人标识，多个用逗号分隔，例如 ops.hk",r"[a-zA-Z0-9._@-]{1,80}(,[a-zA-Z0-9._@-]{1,80})*").split(",")
        base=dict(id=alias,app="gitprobe",environment=env,site=alias.split("-")[0],revision=1,max_disk=100)
    else:
        users=base["users"]
        base=dict(base,revision=base["revision"]+1)
    if (args.scope or ("account" if "scope" in base else "list"))=="account":
        p=dict(base,account=account,region=region,users=users,scope="account",images={},networks={},types=[],keys=[])
        check_policy(p)
        inv=inventory(ec2,p)
        print("页面将显示账号内全部合规资源  "+"  ".join(k+" "+str(len(inv[n])) for k,n in
              (("VPC","networks"),("密钥对","keys"),("镜像","images"),("规格","types"))))
        for n in inv["skipped"]:
            print("不可选的 VPC",n["id"],n["why"])
        print("注意 审批人可以批准任意规格，审批时请核对规格和费用")
        return p
    base.pop("scope",None)
    opts=live_options.read_options(ec2,account,region,None)["options"]
    p=pc.select_policy(base,dict(account=account,region=region),opts,users[0],lambda ids:owners(ec2,ids))
    p["users"]=users
    check_policy(p)
    pc.verify(p,opts,inventory(ec2,p))
    return p


def site_line(ra,params):
    """Public settings shared by all accounts: CA certificates and certificate names."""
    out={}
    for k in ("Query","Upload"):
        anchor=ra.get_trust_anchor(trustAnchorId=params[k])["trustAnchor"]
        require(anchor["source"]["sourceType"]=="CERTIFICATE_BUNDLE","仅支持证书类型的信任锚")
        out[k+"CaPem"]=anchor["source"]["sourceData"]["x509CertificateData"].strip()+"\n"
        out[k+"CN"]=params[k+"CN"]
    return pack(out)


def site_params(line):
    require(line,"新账号需要 --site，请先在已接入账号执行 python3 onboard.py --check 获取")
    d=unpack(line)
    require(set(d)=={"QueryCaPem","QueryCN","UploadCaPem","UploadCN"},"--site 内容不正确")
    for k in ("QueryCaPem","UploadCaPem"):
        require("PRIVATE KEY" not in d[k] and d[k].startswith("-----BEGIN CERTIFICATE-----") and len(d[k])<=4096,k+" 必须是 CA 公钥证书")
    require(d["QueryCN"]!=d["UploadCN"],"查询和上传必须使用不同证书")
    return d


def idle(cp,name):
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        busy=[e["pipelineExecutionId"] for e in page["pipelineExecutionSummaries"] if e["status"] in ("InProgress","Stopping")]
        require(not busy,"有进行中的申请，请先审批或拒绝后再更新 "+" ".join(busy))


def deploy(cfn,name,template,params,current,confirm=input,guard=lambda:None):
    """guard runs right before execution, because the confirmation can take any time."""
    body=encode(template).decode()
    require(len(body.encode())<=51200,"模板超过 51200 字节，请减少可选资源")
    kind="UPDATE" if current else "CREATE"
    keep=parameters(current) if current else {}
    values=[dict(ParameterKey=k,UsePreviousValue=True) if k in keep and k not in params else dict(ParameterKey=k,ParameterValue=params[k])
            for k in template["Parameters"] if k in keep or k in params]
    change="gitprobe-"+time.strftime("%Y%m%d%H%M%S")
    cfn.create_change_set(StackName=name,ChangeSetName=change,ChangeSetType=kind,TemplateBody=body,
                          Parameters=values,Capabilities=["CAPABILITY_IAM"])
    ref=dict(StackName=name,ChangeSetName=change)
    try:
        cfn.get_waiter("change_set_create_complete").wait(**ref,WaiterConfig=dict(Delay=3,MaxAttempts=60))
    except WaiterError:
        d=cfn.describe_change_set(**ref)
        why=d.get("StatusReason","")
        if d.get("Status") in ("CREATE_PENDING","CREATE_IN_PROGRESS"):
            raise Denied("变更集仍在生成，未修改 AWS。请稍后重新执行同一条命令") from None
        # It may have finished right after the last poll. Then it is reviewed below like any other.
        ready=d.get("Status")=="CREATE_COMPLETE"
        if not ready:
            cfn.delete_change_set(**ref)
        if "didn't contain changes" in why or "No updates are to be performed" in why:
            print("模板没有变化，直接检查")
            return False
        if not ready:
            raise Denied("变更集创建失败 "+why) from None
    rows=[]
    token={}
    while True:
        page=cfn.describe_change_set(**ref,**token)
        rows.extend(c["ResourceChange"] for c in page["Changes"])
        if not page.get("NextToken"):
            break
        token=dict(NextToken=page["NextToken"])
    print("\n将要执行的变更",name)
    for r in rows:
        print(" ",r["Action"],r["LogicalResourceId"],r["ResourceType"],"替换="+r["Replacement"] if r.get("Replacement") else "")
    risky=[]
    for r in rows:
        # A modification without a clear answer on replacement counts as a risk.
        if r["Action"]!="Add" and (r["Action"]!="Modify" or r.get("Replacement")!="False"):
            risky.append(r["LogicalResourceId"])
            why=[d.get("Target",{}).get("Name") or d.get("Target",{}).get("Attribute","") for d in r.get("Details",[])
                 if d.get("Target",{}).get("RequiresRecreation","Never")!="Never"]
            print("  停止原因",r["LogicalResourceId"],r["Action"],r.get("Replacement",""),*why)
    if risky:
        cfn.delete_change_set(**ref)
        raise Denied("变更会删除或重建资源，或无法确定是否重建，已取消，请人工核对 "+" ".join(risky))
    if confirm("确认执行请输入 DEPLOY，其他输入取消 ").strip()!="DEPLOY":
        cfn.delete_change_set(**ref)
        raise Denied("已取消，未修改 AWS")
    try:
        guard()
    except Exception:
        cfn.delete_change_set(**ref)
        raise
    cfn.execute_change_set(**ref)
    print("正在部署，通常需要几分钟…",flush=True)
    try:
        cfn.get_waiter("stack_"+kind.lower()+"_complete").wait(StackName=name,WaiterConfig=dict(Delay=10,MaxAttempts=120))
    except WaiterError:
        status=cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        if status in ("CREATE_IN_PROGRESS","UPDATE_IN_PROGRESS","UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"):
            raise Denied("等待超时，堆栈仍在部署 "+status+"，并未失败。完成后用相同的区域和堆栈名执行 onboard.py --check") from None
        if status==kind+"_COMPLETE":
            return True
        for e in cfn.describe_stack_events(StackName=name)["StackEvents"][:40]:
            if e["ResourceStatus"].endswith("FAILED"):
                print("FAIL",e["LogicalResourceId"],e.get("ResourceStatusReason",""))
        raise Denied("部署失败，堆栈状态 "+status+"，请按上面的原因处理") from None
    return True


def one(v):
    """IAM may return a single value as text or as a list."""
    return set(v) if isinstance(v,list) else {v}


def check_trust(iam,role,want):
    doc=iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]["Statement"]
    require(len(doc)==1,"信任语句数量不符")
    s=doc[0]
    require(set(s)<={"Sid","Effect","Principal","Action","Condition"} and s["Effect"]=="Allow","信任语句不符")
    require(s["Principal"]=={"Service":"rolesanywhere.amazonaws.com"},"信任主体不符")
    require(one(s["Action"])=={"sts:AssumeRole","sts:SetSourceIdentity","sts:TagSession"},"信任操作不符")
    have={op:{k:one(v) for k,v in rows.items()} for op,rows in s["Condition"].items()}
    require(have=={op:{k:{v} for k,v in rows.items()} for op,rows in want.items()},"信任条件不符")
    require(iam.list_role_policies(RoleName=role)["PolicyNames"]==["ec2request"]
            and iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]==[],"角色有额外权限策略")
    return True


def check_stages(pipe,out):
    want=[("Source","Source","S3"),("Plan","Build","CodeBuild"),("Review","Approval","Manual"),("Apply","Build","CodeBuild")]
    require([x["name"] for x in pipe["stages"]]==[w[0] for w in want],"阶段不符")
    acts=[]
    for x,(name,category,provider) in zip(pipe["stages"],want):
        # Conditions can skip a stage, the approval included.
        require(not {"beforeEntry","onSuccess","onFailure"}&set(x),name+" 阶段设置了进入或结果条件，可能跳过审批")
        require(len(x["actions"])==1,name+" 阶段的动作数量不符")
        a=x["actions"][0]
        require((a["actionTypeId"]["category"],a["actionTypeId"]["owner"],a["actionTypeId"]["provider"])==(category,"AWS",provider),name+" 动作不符")
        acts.append(a)
    source,plan,review,apply=acts
    c=source["configuration"]
    require((c["S3Bucket"],c["S3ObjectKey"],c["PollForSourceChanges"])==(out["Inbox"],"ec2/source.zip","false"),"来源不符")
    require(plan["configuration"]["ProjectName"]==out["PlanProject"] and apply["configuration"]["ProjectName"]==out["ApplyProject"],"构建项目不符")
    env={v["name"]:v["value"] for v in json.loads(apply["configuration"]["EnvironmentVariables"])}
    require(env.get("APPROVED_HASH")=="#{PlanVars.PROOF}","Apply 未绑定已审批的计划")
    require(review.get("timeoutInMinutes")==stack.REVIEW_MINUTES,"审批时限不符")
    return True


def check_trigger(events,name,template,out,pipeline):
    rule=events.describe_rule(Name=name)
    require(rule["State"]=="ENABLED","规则未启用")
    require(json.loads(rule["EventPattern"])=={"source":["aws.s3"],"detail-type":["Object Created"],
        "detail":{"bucket":{"name":[out["Inbox"]]},"object":{"key":["ec2/source.zip"]}}},"规则条件不符")
    rows=events.list_targets_by_rule(Rule=name)["Targets"]
    require(len(rows)==1 and rows[0]["Arn"]==pipeline and rows[0].get("RoleArn"),"规则目标不符")
    want=template["Resources"]["Trigger"]["Properties"]["Targets"][0]["InputTransformer"]
    have=rows[0].get("InputTransformer",{})
    require(have.get("InputPathsMap")==want["InputPathsMap"] and have.get("InputTemplate")==want["InputTemplate"],"未按 S3 版本触发")
    return True


def records_writes(ct,arn):
    """Management write events are recorded, the ones that show approvals and role use."""
    d=ct.get_event_selectors(TrailName=arn)
    for e in d.get("EventSelectors") or []:
        if e.get("IncludeManagementEvents") and e.get("ReadWriteType") in ("All","WriteOnly"):
            return True
    for e in d.get("AdvancedEventSelectors") or []:
        f={x["Field"]:x for x in e["FieldSelectors"]}
        if f.get("eventCategory",{}).get("Equals")==["Management"] and f.get("readOnly",{}).get("Equals")!=["true"]:
            return True
    return False


def verify(aws,s,p):
    """Read-only checks on what is really deployed. Returns the failed items."""
    out,par=outputs(s),parameters(s)
    account,region=p["account"],p["region"]
    template=stack.build({"policy":p})
    failed=[]
    def test(title,fn):
        try:
            ok=fn()
            note=""
        except (ClientError,BotoCoreError,KeyError,IndexError,TypeError,ValueError) as e:
            ok,note=False," "+(e.operation_name+" "+e.response["Error"]["Code"] if isinstance(e,ClientError) else type(e).__name__+" "+str(e))
        print("OK  " if ok else "FAIL",title+note)
        if not ok:
            failed.append(title)
    test("堆栈状态 "+s["StackStatus"],lambda:s["StackStatus"] in DONE)
    test("策略摘要一致",lambda:out["PolicyHash"]==digest(p))
    pipe=aws("codepipeline").get_pipeline(name=out["Pipeline"])["pipeline"]
    test("流水线并行执行",lambda:pipe["pipelineType"]=="V2" and pipe["executionMode"]=="PARALLEL")
    test("执行前必须人工审批，且只执行已审批的计划",lambda:check_stages(pipe,out))
    s3=aws("s3")
    for k in ("Inbox","State","Artifacts"):
        test("存储桶 "+k+" 版本控制、加密、禁止公开",lambda:
             s3.get_bucket_versioning(Bucket=out[k]).get("Status")=="Enabled"
             and bool(s3.get_bucket_encryption(Bucket=out[k])["ServerSideEncryptionConfiguration"]["Rules"])
             and all(s3.get_public_access_block(Bucket=out[k])["PublicAccessBlockConfiguration"].values()))
    test("投递桶已开启事件通知",lambda:"EventBridgeConfiguration" in s3.get_bucket_notification_configuration(Bucket=out["Inbox"]))
    ra=aws("rolesanywhere")
    for k in ("Query","Upload"):
        anchor=out[k+"AnchorId"]
        want={"ArnEquals":{"aws:SourceArn":"arn:aws:rolesanywhere:"+region+":"+account+":trust-anchor/"+anchor},
              "StringEquals":{"aws:SourceAccount":account,"aws:PrincipalTag/x509Subject/CN":par[k+"CN"]}}
        test(k+" 角色只信任证书 "+par[k+"CN"],lambda:check_trust(aws("iam"),out[k+"Role"],want))
        def profile():
            d=ra.get_profile(profileId=out[k+"Profile"].rsplit("/",1)[1])["profile"]
            return (ra.get_trust_anchor(trustAnchorId=anchor)["trustAnchor"]["enabled"] and d["enabled"]
                    and d["roleArns"]==["arn:aws:iam::"+account+":role/"+out[k+"Role"]])
        test(k+" 信任锚和 Profile 已启用并绑定正确角色",profile)
    test("查询和上传证书不同",lambda:par["QueryCN"]!=par["UploadCN"])
    test("S3 触发规则指向此流水线",lambda:check_trigger(aws("events"),
        aws("cloudformation").describe_stack_resource(StackName=s["StackName"],LogicalResourceId="Trigger")["StackResourceDetail"]["PhysicalResourceId"],
        template,out,"arn:aws:codepipeline:"+region+":"+account+":"+out["Pipeline"]))
    def options():
        inv=inventory(aws("ec2"),p)
        if "scope" not in p:
            pc.verify(p,inv,inv)
        return True
    test("全部可选镜像、规格、密钥对和网络有效",options)
    def trail():
        for t in aws("cloudtrail").describe_trails()["trailList"]:
            if not (t.get("IsMultiRegionTrail") or t.get("HomeRegion")==region):
                continue
            ct=aws("cloudtrail",region_name=t["HomeRegion"])
            state=ct.get_trail_status(Name=t["TrailARN"])
            if state["IsLogging"] and not state.get("LatestDeliveryError") and records_writes(ct,t["TrailARN"]):
                return True
        return False
    test("CloudTrail 正在记录管理操作",trail)
    print("提示 EnableApply =",par["EnableApply"],"（true 才会在审批后创建实例）")
    print("提示 请另行确认审批人与申请人不是同一人，并已启用 MFA")
    return failed


def main():
    a=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--site",help="已接入账号输出的公共配置，仅新账号需要")
    a.add_argument("--region")
    a.add_argument("--stack")
    a.add_argument("--id")
    a.add_argument("--env")
    a.add_argument("--users")
    a.add_argument("--check",action="store_true",help="只检查，不修改")
    a.add_argument("--reselect",action="store_true",help="重新选择已接入账号的可选资源")
    a.add_argument("--scope",choices=("list","account"),help="list 逐项选择可用资源，account 显示账号内全部合规资源")
    a.add_argument("--apply",choices=("on","off"),help="开启或关闭审批后的实际创建")
    args=a.parse_args()
    ses=boto3.Session(region_name=args.region)
    region=ses.region_name
    require(region,"请用 --region 指定区域")
    require(args.stack is None or matches("[a-zA-Z][a-zA-Z0-9-]{0,127}",args.stack),"堆栈名称无效")
    require(args.apply!="on" or not (args.reselect or args.scope),"更改可选资源和开启实际创建需要分两次执行，请先不带 --apply on")
    account=ses.client("sts").get_caller_identity()["Account"]
    print("AWS 账号",account,"区域",region)
    cfn=ses.client("cloudformation")
    current=find(cfn,args.stack)
    params={} if args.apply is None else {"EnableApply":"true" if args.apply=="on" else "false"}
    if current:
        name=current["StackName"]
        print("已有堆栈",name,current["StackStatus"])
        require(current["StackStatus"] in DONE,"堆栈正在变更或状态异常，请先处理")
        p=saved_policy(cfn,current)
        require(p["account"]==account and p["region"]==region,"堆栈策略不属于当前账号或区域")
        if not args.check:
            cp,pipe,old=ses.client("codepipeline"),outputs(current)["Pipeline"],p
            idle(cp,pipe)
            if args.apply=="on":
                print("\n开启前检查")
                bad=verify(ses.client,current,p)
                require(not bad,"检查未通过，未开启实际创建。请先不带 --apply 执行一次更新 "+"、".join(bad))
            if args.reselect or (args.scope and args.scope!=("account" if "scope" in p else "list")):
                p=choose_policy(ses.client("ec2"),account,region,args,p)
            parallel=cp.get_pipeline(name=pipe)["pipeline"].get("executionMode")=="PARALLEL"
            if parameters(current)["EnableApply"]=="true" and args.apply is None and (p!=old or not parallel):
                params["EnableApply"]="false"
                print("流水线执行方式或可选资源有变化，本次更新会先关闭实际创建。验证后再用 --apply on 开启")
    else:
        require(not args.check,"当前账号没有 GitProbe 堆栈")
        name=args.stack or DEFAULT
        require(args.apply!="on","新账号请先部署并用一单验证到审批，再用 --apply on 开启")
        leftover(cfn,name)
        params={**site_params(args.site),**params}
        p=choose_policy(ses.client("ec2"),account,region,args)
    if not args.check:
        guard=(lambda pipe=outputs(current)["Pipeline"]:idle(ses.client("codepipeline"),pipe)) if current else (lambda:None)
        fresh=not current
        deploy(cfn,name,stack.build({"policy":p}),params,current,guard=guard)
        current=find(cfn,name)
        require(current,"部署后未找到堆栈输出")
        want,have=params.get("EnableApply"),parameters(current)["EnableApply"]
        require(want in (None,have),"实际创建开关与要求不一致，要求 "+str(want)+"，实际 "+have+"。请勿恢复投递，先在 CloudFormation 核对")
    print("\n部署检查")
    out,par=outputs(current),parameters(current)
    failed=verify(ses.client,current,p)
    again="python3 onboard.py --region "+region+" --stack "+name
    if not failed:
        site=site_line(ses.client("rolesanywhere"),dict(par,Query=out["QueryAnchorId"],Upload=out["UploadAnchorId"]))
        print("\n其他账号使用的统一命令（只含公钥证书，不含密钥）")
        print("python3 onboard.py --site '"+site+"'")
    elif par["EnableApply"]=="true":
        print("\n注意 此账号当前已开启实际创建。处理完成前如需停止，执行 "+again+" --apply off")
    require(not failed,"有检查未通过，暂不要接入 ECS "+"、".join(failed))
    if not args.check and fresh:
        print("\n新存储桶的版本控制和事件通知需要时间生效，请至少等待 15 分钟再提交第一单")
    print("\n此账号后续操作使用  "+again+"  再加 --check、--apply on 等选项")
    print("\n在 ECS 的 /opt/GitProbe-EC2 目录执行，登记此账号")
    print("sudo python3 -B admin.py add '"+pack(dict(product="ec2",policy=p,outputs=out))+"'")


if __name__=="__main__":
    try:
        main()
    except (Denied,EOFError,KeyboardInterrupt,BotoCoreError,ClientError) as e:
        sys.exit("STOP "+(str(e) or "已取消"))
