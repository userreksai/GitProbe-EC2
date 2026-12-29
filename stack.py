"""Build one local-account CloudFormation stack from a reviewed catalog entry."""
import base64, io, json, sys, zipfile
from pathlib import Path
from policy import check_policy, require, encode, digest
from live_options import CANONICAL

HERE=Path(__file__).resolve().parent
REVIEW_MINUTES=23*60


def ref(k):
    return {"Ref":k}


def sub(s):
    return {"Fn::Sub":s}


def att(k,a="Arn"):
    return {"Fn::GetAtt":[k,a]}


def allow(actions,resource,condition=None):
    return dict(Effect="Allow",Action=actions.split(),Resource=resource,**({"Condition":condition} if condition else {}))


def doc(rules):
    return {"Version":"2012-10-17","Statement":rules}


def spec(mode,p):
    data=io.BytesIO()
    with zipfile.ZipFile(data,"w") as z:
        for f in ("policy.py","live_options.py","runner.py","main.tf","policy.json"):
            z.writestr(zipfile.ZipInfo(f),encode(p) if f=="policy.json" else (HERE/f).read_bytes(),zipfile.ZIP_DEFLATED)
    commands=["set -eu","cd /tmp",
        "echo "+base64.b64encode(data.getvalue()).decode()+" | base64 -d > trusted.zip",
        "unzip -qo trusted.zip -d /tmp/trusted",
        "curl -fsS https://releases.hashicorp.com/terraform/1.11.4/terraform_1.11.4_linux_amd64.zip -o tf.zip",
        "echo '1ce994251c00281d6845f0f268637ba50c0005657eb3cf096b92f753b42ef4dc  tf.zip' | sha256sum -c -",
        "unzip -oq tf.zip terraform",
        "python3 -m pip install --disable-pip-version-check -q --target /tmp/trusted boto3==1.38.46",
        "python3 /tmp/trusted/runner.py "+mode,
        'cd "$CODEBUILD_SRC_DIR"']
    b={"version":"0.2","phases":{"build":{"commands":commands}}}
    if mode=="Plan":
        commands.extend(['export PROOF="$(cat digest.txt)"','export SUMMARY="$(cat summary.txt)"'])
        b["env"]={"exported-variables":["PROOF","SUMMARY"]}
        b["artifacts"]={"base-directory":"out","files":["request.json","saved.tfplan","review.json","provider.lock"]}
    return encode(b).decode()


def build(t):
    p=t["policy"]
    check_policy(p)
    region,account=p["region"],p["account"]
    resources={}
    outputs={"PolicyHash":{"Value":digest(p)}}
    def put(key,kind,**props):
        resources[key]={"Type":"AWS::"+kind,"Properties":props}
    def role(name,service,rules,trust=None):
        assume=allow("sts:AssumeRole"+(" sts:SetSourceIdentity sts:TagSession" if trust else ""),"*",trust)
        del assume["Resource"]
        assume["Principal"]={"Service":service+".amazonaws.com"}
        put(name,"IAM::Role",AssumeRolePolicyDocument=doc([assume]),
            Policies=[dict(PolicyName="ec2request",PolicyDocument=doc(rules))])
    for b in ("Inbox","State","Artifacts"):
        put(b,"S3::Bucket",BucketEncryption={"ServerSideEncryptionConfiguration":[{"ServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]},
            PublicAccessBlockConfiguration=dict(BlockPublicAcls=True,BlockPublicPolicy=True,IgnorePublicAcls=True,RestrictPublicBuckets=True),
            VersioningConfiguration={"Status":"Enabled"},
            **({"NotificationConfiguration":{"EventBridgeConfiguration":{"EventBridgeEnabled":True}}} if b=="Inbox" else {}))
        resources[b].update(DeletionPolicy="Retain",UpdateReplacePolicy="Retain")
        outputs[b]={"Value":ref(b)}
    source=sub("$"+"{Inbox.Arn}/ec2/source.zip")
    results=sub("$"+"{Inbox.Arn}/results/*")
    artifacts=sub("$"+"{Artifacts.Arn}/*")
    state=sub("$"+"{State.Arn}/ec2/*/terraform.tfstate")
    locks=sub("$"+"{State.Arn}/ec2/*/terraform.tfstate.tflock")
    pipeline=sub("arn:aws:codepipeline:$"+"{AWS::Region}:$"+"{AWS::AccountId}:$"+"{Pipeline}")
    read=allow("ec2:DescribeVpcs ec2:DescribeKeyPairs ec2:DescribeSecurityGroups ec2:DescribeSubnets ec2:DescribeInstanceTypes ec2:DescribeInstanceTypeOfferings ec2:DescribeImages","*",{"StringEquals":{"aws:RequestedRegion":region}})
    conditions={"Live":{"Fn::Equals":[ref("EnableApply"),"true"]}}
    for k,rules in [
        ("Query",[read,allow("codepipeline:ListPipelineExecutions codepipeline:GetPipelineExecution codepipeline:ListActionExecutions",pipeline),
                  allow("s3:GetObject",results)]),
        ("Upload",[allow("s3:PutObject",source),allow("s3:ListBucketVersions",att("Inbox"),{"StringEquals":{"s3:prefix":"ec2/source.zip"}})])]:
        # Keep a trust anchor that is already in use, otherwise create it from the CA certificate.
        conditions["New"+k+"Anchor"]={"Fn::Equals":[ref(k+"AnchorId"),""]}
        put(k+"Anchor","RolesAnywhere::TrustAnchor",Name=sub("$"+"{AWS::StackName}-"+k),Enabled=True,
            Source=dict(SourceType="CERTIFICATE_BUNDLE",SourceData=dict(X509CertificateData=ref(k+"CaPem"))))
        # Filling in AnchorId later must not delete the anchor that the role still trusts.
        resources[k+"Anchor"].update(Condition="New"+k+"Anchor",DeletionPolicy="RetainExceptOnCreate",UpdateReplacePolicy="Retain")
        anchor={"Fn::If":["New"+k+"Anchor",ref(k+"Anchor"),ref(k+"AnchorId")]}
        outputs[k+"AnchorId"]={"Value":anchor}
        role(k+"Role","rolesanywhere",rules,{"ArnEquals":{"aws:SourceArn":{"Fn::Join":["",[
            "arn:aws:rolesanywhere:"+region+":"+account+":trust-anchor/",anchor]]}},
            "StringEquals":{"aws:SourceAccount":account,"aws:PrincipalTag/x509Subject/CN":ref(k+"CN")}})
        put(k+"Profile","RolesAnywhere::Profile",Name=sub("$"+"{AWS::StackName}-"+k),Enabled=True,
            DurationSeconds=900,RoleArns=[att(k+"Role")])
        outputs[k+"Role"]={"Value":ref(k+"Role")}
        outputs[k+"Profile"]={"Value":att(k+"Profile","ProfileArn")}
    for mode in ("Plan","Apply"):
        rules=[read,allow("logs:CreateLogGroup logs:CreateLogStream logs:PutLogEvents",
            "arn:aws:logs:"+region+":"+account+":log-group:/aws/codebuild/*"),
            allow("s3:GetBucketLocation s3:GetBucketVersioning",[att("Artifacts"),att("State")]),
            allow("s3:GetObject s3:GetObjectVersion"+(" s3:PutObject" if mode=="Plan" else ""),artifacts),
            allow("s3:ListBucket",att("State")),allow("s3:GetObject"+(" s3:PutObject" if mode=="Apply" else ""),state),
            allow("s3:GetObject s3:PutObject s3:DeleteObject",locks),
            allow("ec2:DescribeInstances ec2:DescribeInstanceAttribute ec2:DescribeInstanceCreditSpecifications ec2:DescribeInstanceStatus ec2:DescribeVolumes ec2:DescribeNetworkInterfaces ec2:DescribeTags ec2:DescribeSpotInstanceRequests ec2:DescribeAddresses","*",{"StringEquals":{"aws:RequestedRegion":region}})]
        if mode=="Apply":
            base="arn:aws:ec2:"+region+":"+account+":"
            choices=["arn:aws:ec2:"+region+"::image/"+i for i in p["images"]]
            choices.extend(base+"key-pair/"+i for i in p["keys"])
            for net in p["networks"].values():
                choices.extend(base+"subnet/"+i for i in net["subnets"])
                choices.extend(base+"security-group/"+i for i in net["groups"])
            choices.append(base+"network-interface/*")
            launch={"StringEquals":{"ec2:MetadataHttpTokens":"required","aws:RequestTag/ManagedBy":"GitProbe"}}
            if "scope" in p:
                choices.extend(base+k+"/*" for k in ("key-pair","subnet","security-group"))
            else:
                launch["StringEquals"]["ec2:InstanceType"]=p["types"]
            rules.extend([allow("s3:PutObject",[results,sub("$"+"{State.Arn}/receipts/*")])])
            # Only the Apply project can have launch permission.
            for statement in [allow("ec2:RunInstances",choices),
                 allow("ec2:RunInstances",base+"instance/*",launch),
                 allow("ec2:RunInstances",base+"volume/*",{"Bool":{"ec2:Encrypted":"true"},"StringEquals":{"ec2:VolumeType":"gp3"},"NumericLessThanEquals":{"ec2:VolumeSize":str(p["max_disk"])}}),
                 allow("ec2:CreateTags",[base+"instance/*",base+"volume/*"],{"StringEquals":{"ec2:CreateAction":"RunInstances"}})]:
                rules.append({"Fn::If":["Live",statement,ref("AWS::NoValue")]})
            if "scope" in p:
                # Only official publishers and this account's own images.
                rules.append({"Fn::If":["Live",allow("ec2:RunInstances","arn:aws:ec2:"+region+"::image/*",
                    {"StringEquals":{"ec2:Owner":["amazon",CANONICAL,account]}}),ref("AWS::NoValue")]})
        role(mode+"Role","codebuild",rules)
        put(mode,"CodeBuild::Project",Artifacts={"Type":"CODEPIPELINE"},ServiceRole=att(mode+"Role"),
            Source={"Type":"CODEPIPELINE","BuildSpec":spec(mode,p)},TimeoutInMinutes=30,
            Environment={"Type":"LINUX_CONTAINER","ComputeType":"BUILD_GENERAL1_SMALL","Image":"aws/codebuild/standard:7.0",
            "EnvironmentVariables":[dict(Name=k,Value=ref(v)) for k,v in
              [("STATE_BUCKET","State"),("INBOX","Inbox"),("ENABLE_APPLY","EnableApply")]]})
    role("PipelineRole","codepipeline",[
        allow("s3:GetBucketVersioning s3:GetBucketLocation",[att("Inbox"),att("Artifacts")]),
        allow("s3:GetObject s3:GetObjectVersion",source),allow("s3:GetObject s3:GetObjectVersion s3:PutObject",artifacts),
        allow("codebuild:StartBuild codebuild:BatchGetBuilds",[att("Plan"),att("Apply")])])
    def stage(name,category,provider,config,inp=None,out=None,ns=None):
        a=dict(Name=name,ActionTypeId=dict(Category=category,Owner="AWS",Provider=provider,Version="1"),Configuration=config,RunOrder=1)
        if inp:
            a["InputArtifacts"]=[{"Name":inp}]
        if out:
            a["OutputArtifacts"]=[{"Name":out}]
        if ns:
            a["Namespace"]=ns
        return dict(Name=name,Actions=[a])
    def cb(name):
        variables=[{"name":"RUN_ID","value":"#{codepipeline.PipelineExecutionId}","type":"PLAINTEXT"}]
        if name=="Apply":
            variables.append(dict(name="APPROVED_HASH",value="#{PlanVars.PROOF}",type="PLAINTEXT"))
        return dict(ProjectName=ref(name),EnvironmentVariables=encode(variables).decode())
    review=stage("Review","Approval","Manual",{"CustomData":"Approve within 23h. Check Plan logs and Git PR. +1 EC2 / 0 modify / 0 destroy. #{PlanVars.SUMMARY} SHA256 #{PlanVars.PROOF}"})
    # The runner refuses a plan older than 24 hours, so the approval has to end before that.
    review["Actions"][0]["TimeoutInMinutes"]=REVIEW_MINUTES
    put("Pipeline","CodePipeline::Pipeline",RoleArn=att("PipelineRole"),PipelineType="V2",ExecutionMode="PARALLEL",
        RestartExecutionOnUpdate=False,ArtifactStore=dict(Type="S3",Location=ref("Artifacts")),Stages=[
            stage("Source","Source","S3",dict(S3Bucket=ref("Inbox"),S3ObjectKey="ec2/source.zip",PollForSourceChanges="false"),out="Request"),
            stage("Plan","Build","CodeBuild",cb("Plan"),"Request","Saved","PlanVars"),
            review,
            stage("Apply","Build","CodeBuild",cb("Apply"),"Saved")])
    outputs["Pipeline"]={"Value":ref("Pipeline")}
    outputs["PlanProject"]={"Value":ref("Plan")}
    outputs["ApplyProject"]={"Value":ref("Apply")}
    outputs["ReviewActionArn"]={"Value":sub("arn:aws:codepipeline:$"+"{AWS::Region}:$"+"{AWS::AccountId}:$"+"{Pipeline}/Review/Review")}
    role("EventsRole","events",[allow("codepipeline:StartPipelineExecution",pipeline)])
    put("Trigger","Events::Rule",State="ENABLED",EventPattern={"source":["aws.s3"],"detail-type":["Object Created"],
        "detail":{"bucket":{"name":[ref("Inbox")]},"object":{"key":["ec2/source.zip"]}}},
        Targets=[dict(Arn=pipeline,Id="ec2",RoleArn=att("EventsRole"),InputTransformer=dict(
            InputPathsMap=dict(version="$.detail.object.version-id"),
            InputTemplate='{"sourceRevisions":[{"actionName":"Source","revisionType":"S3_OBJECT_VERSION_ID","revisionValue":<version>}]}'))])
    params={"EnableApply":{"Type":"String","AllowedValues":["false","true"],"Default":"false"}}
    for k in ("Upload","Query"):
        params[k+"CN"]=dict(Type="String",AllowedPattern="[a-zA-Z0-9.-]+",Default="git-"+k.lower()+"-01")
        params[k+"AnchorId"]=dict(Type="String",AllowedPattern="([0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})?",Default="",
            Description="Existing trust anchor. Leave empty to create one from "+k+"CaPem")
        params[k+"CaPem"]=dict(Type="String",Default="",Description="Public CA certificate, never a private key")
    def filled(k):
        return {"Fn::Not":[{"Fn::Equals":[ref(k),""]}]}
    checks=[{"Assert":{"Fn::Equals":[ref("AWS::"+k),v]},"AssertDescription":"Wrong "+k}
            for k,v in (("AccountId",account),("Region",region))]
    def empty(k):
        return {"Fn::Equals":[ref(k),""]}
    checks.extend({"Assert":{"Fn::Or":[{"Fn::And":[filled(k+a),empty(k+b)]} for a,b in (("AnchorId","CaPem"),("CaPem","AnchorId"))]},
                   "AssertDescription":"Set exactly one of "+k+"AnchorId and "+k+"CaPem"} for k in ("Upload","Query"))
    checks.append({"Assert":{"Fn::Not":[{"Fn::Equals":[ref("QueryCN"),ref("UploadCN")]}]},
                   "AssertDescription":"QueryCN and UploadCN must be different certificates"})
    return dict(AWSTemplateFormatVersion="2010-09-09",Parameters=params,
        Rules={"Destination":{"Assertions":checks}},
        Conditions=conditions,Resources=resources,Outputs=outputs)


if __name__=="__main__":
    src,key,dest=sys.argv[1:]
    c=json.loads(Path(src).read_text(encoding="utf-8-sig"))
    targets=[t for t in c["targets"] if t["policy"]["id"]==key]
    require(len(targets)==1,"目标不唯一")
    raw=encode(build(targets[0]))
    Path(dest).write_bytes(raw)
    print("Template bytes",len(raw),"EnableApply default false")
