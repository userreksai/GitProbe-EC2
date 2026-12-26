"""Offline contract tests. No access to actual AWS, credentials or Git repositories."""
import base64, copy, hashlib, hmac, io, json, tempfile, unittest, zipfile
from pathlib import Path
from unittest.mock import Mock,patch
from fastapi.testclient import TestClient
import api, common, policy, runner, stack, upload, appsmith, admin

ROOT=Path(__file__).parent
V="vpc-1234567890abcdef0"
G="sg-1234567890abcdef0"
S="subnet-1234567890abcdef0"
I="ami-1234567890abcdef0"
SHA="f"*40
KEY="A"*43
HOOK="b"*32


def fixture():
    c=json.loads((ROOT/"catalog.example.json").read_text(encoding="utf8").replace("-00000000000000000","-1234567890abcdef0"))
    t=c["targets"][0]
    t["policy"]["keys"]=["ops-key"]
    t["enabled"]=True
    t["policy"]["images"][I]["owner"]="123456789012"
    return c


def aws():
    owner="111122223333"
    e=Mock()
    e.describe_images.return_value={"Images":[dict(ImageId=I,RootDeviceName="/dev/sda1",RootDeviceType="ebs",
        OwnerId="123456789012",State="available",VirtualizationType="hvm",Architecture="x86_64",
        BlockDeviceMappings=[dict(DeviceName="/dev/sda1",Ebs={"VolumeSize":10})])]}
    e.get_paginator.return_value.paginate.return_value=[{"InstanceTypeOfferings":[dict(InstanceType="t3.micro",Location="ap-east-1a")]}]
    e.describe_instance_types.return_value={"InstanceTypes":[dict(InstanceType="t3.micro",SupportedRootDeviceTypes=["ebs"],
        ProcessorInfo={"SupportedArchitectures":["x86_64"]},VCpuInfo={"DefaultVCpus":2},MemoryInfo={"SizeInMiB":1024})]}
    e.describe_key_pairs.return_value={"KeyPairs":[dict(KeyName="ops-key",KeyFingerprint="example")]}
    e.describe_vpcs.return_value={"Vpcs":[dict(VpcId=V,State="available",OwnerId=owner)]}
    e.describe_subnets.return_value={"Subnets":[dict(SubnetId=S,VpcId=V,OwnerId=owner,State="available",
        AvailableIpAddressCount=7,MapPublicIpOnLaunch=False,AvailabilityZone="ap-east-1a",CidrBlock="10.0.1.0/24")]}
    e.describe_security_groups.return_value={"SecurityGroups":[dict(GroupId=G,GroupName="test",OwnerId=owner,VpcId=V,IpPermissions=[])]}
    return e


class Flow(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        folder=Path(td.name)
        self.cfg=fixture()
        self.t=self.cfg["targets"][0]
        self.p=self.t["policy"]
        (folder/"catalog.json").write_bytes(policy.encode(self.cfg))
        (folder/"users.json").write_bytes(policy.encode({hashlib.sha256(KEY.encode()).hexdigest():dict(user="ops.hk",expires=4102444800)}))
        for f in ("internal.key","webhook.key","git.token"):
            (folder/f).write_text(HOOK)
        for m,k,v in [(common,"STATE",folder),(common,"ROOT",folder),(common,"CREDS",folder),(api,"ROOT",folder)]:
            self.enterContext(patch.object(m,k,v))
        api.init()
        self.ec2=aws()
        self.aws=Mock()
        self.aws.client.return_value=self.ec2
        self.enterContext(patch.object(api,"session",return_value=self.aws))
        self.client=TestClient(api.app,headers={"Authorization":"Bearer "+KEY,"Idempotency-Key":"c"*32})
        self.addCleanup(self.client.close)
        self.inv=policy.inventory(self.ec2,self.p)
        self.d=dict(name="app-01",image=I,type="t3.micro",key="ops-key",vpc=V,subnet=S,groups=[G],
                    disk=20,reason="应用功能测试预计使用三天",snapshot=self.inv["snapshot"])
        self.body=dict(target="hk-test",params=self.d)
        self.url="/api/v2/requests"

    def test_access(self):
        c=self.client
        self.assertEqual(c.get("/api/v2/targets",headers={"Authorization":"Bearer unknown"}).status_code,401)
        self.assertEqual(len(c.get("/api/v2/targets").json()["targets"]),1)
        self.assertEqual(c.get("/api/v2/options/a02-test").status_code,409)
        self.assertEqual(c.get("/api/v2/options/hk-test").json(),self.inv)
        with patch.object(common.boto3,"Session") as ses:
            ses.return_value.client.return_value.get_caller_identity.return_value={"Account":"000000000001"}
            self.assertRaises(policy.Denied,common.session,self.t,"query")

    def test_tampering(self):
        for values in [dict(role="admin"),dict(account="123"),dict(user_data="oops"),dict(subnet="wrong"),dict(groups=[G,G]),
                       dict(groups=["unknown"]),dict(vpc="wrong"),dict(image="ami-bad"),dict(type="t4g.micro"),
                       dict(disk=9),dict(disk=True),dict(disk=300),dict(snapshot="stale"),dict(reason="short")]:
            with self.subTest(values=values):
                res=self.client.post(self.url,json=dict(target="hk-test",params={**self.d,**values}))
                self.assertEqual(res.status_code,409,res.text)
        self.assertEqual(self.client.get(self.url).json(),[])

    def test_stale_and_network(self):
        self.ec2.describe_key_pairs.return_value["KeyPairs"][0]["KeyFingerprint"]="rotated"
        self.assertEqual(self.client.post(self.url,json=self.body).status_code,409)
        self.ec2.describe_security_groups.return_value["SecurityGroups"][0]["IpPermissions"]=[dict(IpRanges=[dict(CidrIp="0.0.0.0/0")])]
        self.assertRaises(policy.Denied,policy.inventory,self.ec2,self.p)

    def test_architecture_and_zone(self):
        for key,value in [("arch",["arm64"]),("zones",["ap-east-1b"])]:
            inv=copy.deepcopy(self.inv)
            inv["types"][0][key]=value
            self.assertRaises(policy.Denied,policy.validate,self.d,inv)

    def test_pr_to_delivery(self):
        c=self.client
        self.assertEqual(c.post("/api/v2/preview",json=self.body).status_code,200)
        r=c.post(self.url,json=self.body)
        self.assertEqual(r.status_code,200,r.text)
        rid=r.json()["id"]
        self.assertEqual(r.json(),c.post(self.url,json=self.body).json())
        self.assertEqual(409,c.post(self.url,json={**self.body,"params":{**self.d,"disk":26}}).status_code)
        repo={"full_name":self.cfg["repo"]}
        pr=dict(merged=True,number=12,merge_commit_sha=SHA,base=dict(ref="main",repo=repo),
                head=dict(ref="ec2/"+rid,repo=repo),user=dict(login=self.cfg["bot"]))
        posted={}
        def git(path,body=None,allow404=False):
            if path.startswith("raw/"):
                self.assertTrue(path.endswith("?ref="+SHA))
                return posted["file"]
            if path.startswith("pulls?"):
                return []
            if path.startswith("contents/"):
                if body:
                    posted["file"]=base64.b64decode(body["content"])
                return None
            return pr
        self.enterContext(patch.object(api,"git",git))
        self.enterContext(patch.object(common,"git",git))
        self.assertTrue(api.cycle())
        self.assertEqual(c.get(self.url).json()[0]["stage"],"review")
        raw=policy.encode(dict(repository=repo,action="closed",number=12,pull_request=pr))
        h={"X-Gitea-Event":"pull_request","X-Gitea-Signature":"wrong"}
        self.assertEqual(c.post("/internal/gitea",content=raw,headers=h).status_code,403)
        h["X-Gitea-Signature"]=hmac.new(HOOK.encode(),raw,hashlib.sha256).hexdigest()
        for _ in range(2):
            self.assertEqual(c.post("/internal/gitea",content=raw,headers=h).status_code,200)
        self.enterContext(patch.object(upload,"session",return_value=self.aws))
        self.ec2.put_object.return_value={"VersionId":"v7"}
        up=TestClient(upload.app)
        self.addCleanup(up.close)
        def send(url,**kw):
            r=up.post("/deliver",json=kw["json"],headers=kw["headers"])
            self.assertEqual(r.status_code,200,r.text)
            self.assertEqual(r.json(),up.post("/deliver",json=kw["json"],headers=kw["headers"]).json())
            return r
        with patch.object(api.requests,"post",send):
            self.assertTrue(api.cycle())
        self.assertEqual(c.get(self.url).json()[0]["stage"],"queued")
        self.ec2.put_object.assert_called_once()
        z=zipfile.ZipFile(io.BytesIO(self.ec2.put_object.call_args.kwargs["Body"]))
        self.assertEqual(z.namelist(),["request.json"])
        ticket=json.loads(z.read("request.json"))["ticket"]
        self.assertEqual(json.loads(posted["file"]),ticket)
        policy.check_ticket(ticket,self.p,self.inv)
        posted["file"]+=b" "
        self.assertRaises(policy.Denied,common.merged,12,SHA,ticket)
        with common.db() as con:
            row=con.execute("SELECT * FROM jobs").fetchone()
        self.ec2.list_pipeline_executions.return_value={"pipelineExecutionSummaries":[dict(pipelineExecutionId=k,
            sourceRevisions=[dict(actionName="Source",revisionId=v)]) for k,v in (("other","v8"),("ours","v7"))]}
        for step,status,state in [("Plan","InProgress","planning"),("Review","InProgress","approval"),
             ("Review","Failed","review_failed"),("Apply","InProgress","applying"),("Apply","Succeeded","done")]:
            self.ec2.get_pipeline_execution.return_value={"pipelineExecution":{"status":status}}
            self.ec2.list_action_executions.return_value={"actionExecutionDetails":[dict(startTime=1,status=status,stageName=step)]}
            self.ec2.get_object.return_value={"Body":io.BytesIO(policy.encode(dict(request=rid,sha=SHA,execution="ours",instance="i-demo",private_ip="10.0.0.5")))}
            out=api.pipeline(self.t,row)
            self.assertEqual((out["stage"],out["execution"]),(state,"ours"))
        api.change(row,**out)
        self.assertEqual(c.get(self.url).json()[0]["result"]["instance"],"i-demo")
        self.assertEqual(api.history("other"),[])

    def test_plan_guard(self):
        a=dict(ami=I,instance_type="t3.micro",subnet_id=S,key_name="ops-key",vpc_security_group_ids=[G],
            associate_public_ip_address=False,metadata_options=[dict(http_tokens="required")],
            tags=dict(RequestId="x",Name="app-01"),root_block_device=[dict(encrypted=True,volume_type="gp3",volume_size=20)])
        doc=dict(resource_changes=[dict(address="aws_instance.requested",change=dict(actions=["create"],after=a))])
        ticket=dict(id="x",params=self.d)
        runner.verify_plan(doc,ticket)
        a["associate_public_ip_address"]=True
        self.assertRaises(policy.Denied,runner.verify_plan,doc,ticket)
        a["associate_public_ip_address"]=False
        doc["resource_changes"][0]["change"]["actions"]=["delete","create"]
        self.assertRaises(policy.Denied,runner.verify_plan,doc,ticket)

    def test_bind_and_rotation(self):
        root=common.ROOT
        arn="arn:aws:rolesanywhere:ap-east-1:111122223333:profile/"
        uid="00000000-0000-4000-8000-000000000000"
        out=dict(QueryProfile=arn+uid,QueryRole="ec2-query",UploadProfile=arn+uid,UploadRole="ec2-send",
                 Inbox="test-inbox",Pipeline="test-pipeline",PolicyHash=policy.digest(self.p))
        f=root/"output.json"
        f.write_bytes(policy.encode([{"OutputKey":k,"OutputValue":v} for k,v in out.items()]))
        for _ in range(2):
            admin.configure(root,"hk-test",f,uid,uid,"")
        self.assertEqual((root/"query.config").read_text().count("credential_process"),1)
        self.assertEqual(common.target("hk-test")["inbox"],"test-inbox")
        with patch("builtins.print") as output:
            admin.credentials(root,"ops.hk",1)
            token=output.call_args.args[0]
            self.assertEqual(api.current("Bearer "+token),"ops.hk")
            admin.credentials(root,"ops.hk",0)
            self.assertRaises(api.HTTPException,api.current,"Bearer "+token)

    def test_build(self):
        doc=stack.build(self.t)
        self.assertEqual(doc["Parameters"]["EnableApply"]["Default"],"false")
        self.assertNotIn("ec2:RunInstances",json.dumps(doc["Resources"]["PlanRole"]))
        self.assertLess(len(policy.encode(doc)),51200)
        self.assertIn("S3_OBJECT_VERSION_ID",json.dumps(doc["Resources"]["Trigger"]))
        self.assertNotIn("aws_access_key",json.dumps(appsmith.make("https://ec2.example.org/")))
        self.assertFalse(appsmith.make()[0]["exportedApplication"]["isPublic"])


if __name__=="__main__":
    unittest.main(verbosity=2)
