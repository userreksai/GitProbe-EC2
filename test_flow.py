"""Offline contract tests. No access to actual AWS, credentials or Git repositories."""
import base64, copy, hashlib, hmac, io, json, runpy, tempfile, unittest, zipfile
from pathlib import Path
from unittest.mock import Mock,patch
from fastapi.testclient import TestClient
import api, common, policy, runner, stack, upload, appsmith, admin, git_endpoint, setup_session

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
    c["gitea"]="https://git.example.org"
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

    def test_ce_grants(self):
        first="one@example.org=ops.hk"
        second="two@example.org=ops.two"
        cfg=copy.deepcopy(self.cfg)
        params=(cfg,"hk-test","https://portal.example.org/",8899)
        t,changed=setup_session.configure(*params,[first])
        self.assertFalse(changed)
        self.assertEqual(t["policy"],self.p)
        self.assertRaises(ValueError,setup_session.configure,*params,[first,"two@example.org=ops.hk"])
        t,changed=setup_session.configure(*params,[first,second])
        self.assertTrue(changed)
        self.assertEqual(stack.build(t)["Outputs"]["PolicyHash"]["Value"],policy.digest(t["policy"]))
        self.assertNotIn("one@example.org",json.dumps(stack.build(t)))

    def test_ce_session(self):
        portal="https://portal.example.org"
        setup_session.configure(self.cfg,"hk-test",portal,8899,
                                ["one@example.org=ops.hk","two@example.org=ops.two"])
        (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
        c=self.client
        base="/gitprobe-ec2/api/v2/"
        host={"Host":"portal.example.org"}
        page=c.get("/gitprobe-ec2/",headers=host)
        self.assertEqual(page.status_code,200)
        self.assertNotIn('id="token"',page.text)
        self.assertNotIn("个人申请凭证",page.text)
        self.assertIn("frame-ancestors 'self'",page.headers["Content-Security-Policy"])
        self.assertEqual(c.get("/api/v2/targets").status_code,403)
        self.assertEqual(c.get("/").status_code,404)
        common_headers={**host,"X-GitProbe-UI":"ec2","Origin":portal,"Expected-Merge":"auto"}
        self.assertEqual(c.get(base+"targets",headers=common_headers).status_code,401)
        http=self.enterContext(patch.object(api.requests,"Session")).return_value.__enter__.return_value
        current=dict(email="one@example.org",isAnonymous=False,isEnabled=True)
        result=http.get.return_value
        result.status_code=200
        result.json.return_value={"data":current}
        a={**common_headers,"Cookie":"SESSION=aaaaaaaa; unrelated=ignored","X-GitProbe-Viewer":"one@example.org"}
        b={**common_headers,"Cookie":"SESSION=bbbbbbbb","X-GitProbe-Viewer":"two@example.org"}
        self.assertEqual(c.get(base+"targets",headers=a).json()["user"],"one@example.org")
        http.get.assert_called_with("http://127.0.0.1:8899/api/v1/users/me",
                     headers={"Cookie":"SESSION=aaaaaaaa","Accept":"application/json","Cache-Control":"no-cache"},
                     allow_redirects=False,timeout=(2,6))
        self.assertEqual(c.get(base+"requests",headers=b).status_code,403)
        born=c.get(base+"options/hk-test",headers=a).json()
        body=copy.deepcopy(self.body)
        body["params"]["snapshot"]=born["snapshot"]
        self.assertEqual(c.post(base+"preview",headers=a,json=body).status_code,200)
        for bad in [{"Origin":"https://other.example.org"},{"X-GitProbe-UI":""},{"Host":"evil.example.org"}]:
            self.assertEqual(c.post(base+"requests",headers={**a,**bad},json=body).status_code,403)
        self.assertEqual(c.post(base+"requests",headers=a,json={**body,"user":"ops.two"}).status_code,409)
        rid=c.post(base+"requests",headers=a,json=body).json()["id"]
        self.assertEqual([r["id"] for r in c.get(base+"requests",headers=a).json()],[rid])
        current["email"]="two@example.org"
        self.assertEqual(c.post(base+"requests",headers=a,json=body).status_code,403)
        self.assertEqual(c.get(base+"requests",headers=b).json(),[])
        second=c.post(base+"requests",headers=b,json=body).json()["id"]
        self.assertNotEqual(second,rid)
        self.assertEqual([r["id"] for r in c.get(base+"requests",headers=b).json()],[second])
        with common.db() as conn:
            rows=conn.execute("SELECT * FROM jobs ORDER BY rowid").fetchall()
        self.assertEqual([r["owner"] for r in rows],["appsmith:one@example.org","appsmith:two@example.org"])
        self.assertEqual([json.loads(r["ticket"])["user"] for r in rows],["ops.hk","ops.two"])
        with patch.object(api,"publish",return_value=(123,"a"*40)) as fn, patch.object(api,"private_repo"):
            self.assertEqual(api.advance(rows[0])["stage"],"merging")
            self.assertEqual(fn.call_args.args[2],"one@example.org")
        current["email"]="unknown@example.org"
        self.assertEqual(c.get(base+"targets",headers=a).status_code,403)
        current.update(email="one@example.org",isAnonymous=True)
        self.assertEqual(c.get(base+"targets",headers=a).status_code,401)
        current.update(isAnonymous=False,isEnabled=False)
        self.assertEqual(c.get(base+"targets",headers=a).status_code,401)
        result.status_code=302
        self.assertEqual(c.get(base+"targets",headers=a).status_code,503)
        del self.cfg["appsmith_session"]["users"]["one@example.org"]
        (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
        self.assertRaises(policy.Denied,api.advance,rows[0])

    def test_single_ancestor(self):
        def root(https, port):
            self.cfg.update(appsmith=https, appsmith_ssh_port=port)
            (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
            return self.client.get("/")
        for origin,port,want in [(None,None,"'none'"), (None,18899,"http://127.0.0.1:18899"),
                                 ("https://app.lan",None,"https://app.lan")]:
            page=root(origin,port)
            self.assertEqual(page.status_code,200)
            self.assertIn("frame-ancestors "+want, page.headers["content-security-policy"].split("; "))
            self.assertEqual(page.headers["cache-control"],"no-store")
        for origin,port in [("http://app.lan",None),("https://app.lan",18899),(None,True),
                            (None,65536),(None,443),(None,"18899 *")]:
            self.assertEqual(root(origin,port).status_code,409)

    def test_merge_mode_and_repeat(self):
        self.assertEqual(self.client.post("/api/v2/preview",json=self.body).status_code,200)
        self.assertEqual(self.client.post(self.url,json=self.body,headers={"Expected-Merge":"auto"}).status_code,409)
        self.assertEqual(self.client.get(self.url).json(),[])
        self.t["auto_merge"]=True
        (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
        self.assertEqual(self.client.post(self.url,json=self.body,headers={"Expected-Merge":"manual"}).status_code,409)
        replies=[self.client.post(self.url,json=self.body,headers={"Expected-Merge":"auto"}).json()["id"] for _ in range(2)]
        self.assertEqual(replies[0],replies[1])
        self.assertEqual([x["stage"] for x in self.client.get(self.url).json()],["auto_pending"])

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

    def auto_job(self):
        self.t["auto_merge"]=True
        (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
        self.assertTrue(self.client.get("/api/v2/targets").json()["targets"][0]["auto_merge"])
        rid=self.client.post(self.url,json=self.body).json()["id"]
        repo=dict(full_name=self.cfg["repo"],private=True,default_branch="main",
                  has_pull_requests=True,allow_merge_commits=True)
        self.repo=repo
        self.pr=dict(number=12,merged=False,mergeable=True,state="open",base=dict(ref="main",repo=repo),
                     head=dict(ref="ec2/"+rid,repo=repo,sha="a"*40),user=dict(login=self.cfg["bot"]),
                     merge_base="b"*40,changed_files=1)
        self.commit=dict(sha="a"*40,parents=[dict(sha="b"*40)],
                         files=[dict(filename="requests/"+rid+".json",status="added")])
        self.merges=[]
        self.lost=False
        def git(path,body=None,allow404=False):
            if not path:
                return repo
            if path.startswith("contents/"):
                if not body:
                    return None
                self.file=base64.b64decode(body["content"])
                return dict(commit=dict(sha="a"*40))
            if path.startswith("pulls?"):
                return []
            if path=="pulls" or path=="pulls/12":
                return copy.deepcopy(self.pr)
            if path=="git/commits/"+"a"*40:
                return self.commit
            if path.startswith("raw/"):
                self.assertIn(path,["raw/requests/"+rid+".json?ref="+s for s in ("a"*40,SHA)])
                return self.file
            if path=="pulls/12/merge":
                self.merges.append(body)
                self.pr.update(merged=True,state="closed",merged_by=self.pr["user"],merge_commit_sha=SHA)
                if self.lost:
                    raise TimeoutError
                return None
            raise AssertionError(path)
        for module in (api,common):
            self.enterContext(patch.object(module,"git",git))
        self.assertTrue(api.cycle())
        with common.db() as con:
            job=con.execute("SELECT * FROM jobs").fetchone()
        self.assertEqual(job["stage"],"merging")
        return job

    def test_auto_to_versioned_s3_without_webhook(self):
        job=self.auto_job()
        self.assertTrue(api.cycle())
        self.assertEqual(self.merges,[{"do":"merge","head_commit_id":"a"*40,"force_merge":False,
                                      "delete_branch_after_merge":False}])
        self.assertEqual(self.client.get(self.url).json()[0]["stage"],"delivering")
        self.ec2.put_object.return_value={"VersionId":"v12"}
        def send(url,**kwargs):
            self.assertEqual(url,"http://127.0.0.1:9183/deliver")
            version=upload.deliver(kwargs["json"])
            self.assertEqual(version,upload.deliver(kwargs["json"]))
            return Mock(status_code=200,json=lambda:{"version":version})
        with patch.object(upload,"session",return_value=self.aws),patch.object(api.requests,"post",send):
            self.assertTrue(api.cycle())
        self.ec2.put_object.assert_called_once()
        self.assertEqual(self.client.get(self.url).json()[0]["version"],"v12")
        args=self.ec2.put_object.call_args.kwargs
        self.assertEqual(args["Key"],"ec2/source.zip")
        self.assertEqual(args["ExpectedBucketOwner"],self.p["account"])
        with zipfile.ZipFile(io.BytesIO(args["Body"])) as z:
            self.assertEqual(z.namelist(),["request.json"])
            self.assertEqual(json.loads(z.read("request.json")),dict(ticket=json.loads(job["ticket"]),pr=12,sha=SHA))
        with common.db() as con:
            self.assertEqual(tuple(con.execute("SELECT stage,sha,version FROM jobs").fetchone()),("queued",SHA,"v12"))
            self.assertEqual(con.execute("SELECT count(*) FROM events").fetchone()[0],0)

    def test_auto_guard(self):
        job=self.auto_job()
        for obj,key,bad in [(self.pr["head"],"sha","c"*40),(self.pr["user"],"login","third-party"),
                            (self.pr["base"],"ref","other"),(self.repo,"private",False),
                            (self.repo,"allow_merge_commits",False),(self.pr,"changed_files",2),
                            (self.commit,"files",self.commit["files"]*2),(self.commit,"parents",[]),
                            (self.commit["files"][0],"status","modified")]:
            with self.subTest(key=key),patch.dict(obj,{key:bad}):
                self.assertRaises(policy.Denied,api.advance,job)
        with patch.dict(self.pr,mergeable=False):
            self.assertRaises(api.MergePending,api.advance,job)
        with patch.dict(self.pr,state="closed"):
            self.assertEqual(api.advance(job),dict(stage="closed"))
        with patch.dict(self.pr,merged=True,merged_by={"login":"other"},merge_commit_sha=SHA):
            self.assertRaises(policy.Denied,api.advance,job)
        self.file+=b" "
        self.assertTrue(api.cycle())
        self.assertEqual(self.client.get(self.url).json()[0]["stage"],"blocked")
        self.assertFalse(self.merges)

    def test_auto_recovery_and_post_merge_recheck(self):
        job=self.auto_job()
        self.lost=True
        self.assertRaises(TimeoutError,api.advance,job)
        self.assertTrue(api.cycle())
        self.assertEqual(len(self.merges),1)
        self.file+=b" "
        with patch.object(api.requests,"post") as delivery:
            self.assertTrue(api.cycle())
            delivery.assert_not_called()
        self.assertEqual(self.client.get(self.url).json()[0]["stage"],"blocked")

    def test_auto_config_does_not_convert_existing_requests(self):
        self.client.post(self.url,json=self.body)
        self.t["auto_merge"]=True
        (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
        api.init()
        with patch.object(api,"publish",return_value=(19,None)) as action:
            self.assertTrue(api.cycle())
            self.assertFalse(action.call_args.args[1])
        self.assertEqual(self.client.get(self.url).json()[0]["stage"],"review")
        self.t["auto_merge"]="false"
        (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
        self.assertRaises(policy.Denied,common.target,"hk-test")

    def test_auto_pause(self):
        job=self.auto_job()
        self.t["auto_merge"]=False
        (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
        self.assertRaises(policy.Denied,api.advance,job)
        self.assertFalse(self.merges)

    def test_merge_conflict_rechecks_without_force(self):
        job=self.auto_job()
        original=api.git
        def conflict(path,body=None,allow404=False):
            if body:
                self.assertEqual(path,"pulls/12/merge")
                self.assertIs(body["force_merge"],False)
                raise common.GitError(409)
            return original(path)
        with patch.object(api,"git",conflict):
            self.assertRaises(api.MergePending,api.advance,job)
            self.assertTrue(api.cycle())
        with common.db() as con:
            row=con.execute("SELECT * FROM jobs").fetchone()
        self.assertEqual((row["stage"],row["tries"]),("merging",1))
        self.pr["head"]["sha"]="c"*40
        self.assertRaises(policy.Denied,api.advance,row)
        self.assertFalse(self.merges)

    def test_preinstall_read_only(self):
        name="owner/EC2-requests"
        calls=[]
        def reply(req,timeout):
            calls.append((req.get_method(),req.full_url))
            self.assertIn(req.get_header("Authorization"),("token "+"A"*32,"token "+"B"*32))
            data=dict(private=True,default_branch="main",full_name=name,has_pull_requests=True,
                      allow_merge_commits=True,permissions=dict(pull=True,push=len(calls)<=3,admin=False))
            return io.BytesIO(policy.encode(data))
        self.enterContext(patch("sys.argv",["check","--preinstall","--local","--repo",name]))
        self.enterContext(patch("sys.stdin.isatty",return_value=True))
        self.enterContext(patch("builtins.input",return_value=name))
        self.enterContext(patch("getpass.getpass",side_effect=["A"*32,"B"*32]))
        self.enterContext(patch("git_endpoint.lab_url",return_value="http://10.10.3.1:9173"))
        self.enterContext(patch("git_endpoint.subprocess.check_output",return_value=b'[{"addr_info":[{"local":"10.10.3.1"}]}]'))
        opener=self.enterContext(patch("urllib.request.build_opener"))
        opener.return_value.open.side_effect=reply
        output=self.enterContext(patch("builtins.print"))
        runpy.run_path(str(ROOT/"git-read-check.py"),run_name="__main__")
        self.assertEqual(len(calls),6)
        self.assertTrue(all(method=="GET" and url.startswith("http://10.10.3.1:9173/api/v1/repos/"+name)
                            for method,url in calls))
        self.assertNotIn("A"*32,str(output.call_args_list))
        self.assertNotIn("B"*32,str(output.call_args_list))

    def test_git_merge_no_content(self):
        with patch.object(common.requests,"request") as send:
            for status in (200,204):
                send.return_value=Mock(status_code=status,content=b"")
                self.assertIsNone(common.git("pulls/12/merge",{"do":"merge"}))
                self.assertEqual(send.call_args.args[0],"POST")
            send.return_value=Mock(status_code=409,content=b"conflict")
            self.assertRaises(common.GitError,common.git,"pulls/12/merge",{"do":"merge"})

    def test_same_host_gitea(self):
        cfg=common.ROOT/"app.ini"
        cfg.write_text("APP_NAME = Lab\n[server]\nPROTOCOL = http\nHTTP_ADDR = 10.10.3.1\nHTTP_PORT = 9173\nROOT_URL = https://external.invalid/\n")
        ips=policy.encode([dict(addr_info=[dict(local="10.10.3.1")])])
        with patch.object(git_endpoint.subprocess,"check_output",return_value=ips):
            url=git_endpoint.lab_url(cfg)
            self.assertEqual(url,"http://10.10.3.1:9173")
            for other in ("http://10.10.3.2:9173","http://10.10.3.1:80","http://evil.test:9173",
                          "http://10.10.3.1:9173@evil.test:9173","http://0.0.0.0:9173","http://192.0.2.10:9173"):
                self.assertRaises(ValueError,git_endpoint.local_http,other)
            self.cfg.update(gitea=url,appsmith=None)
            (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
            self.assertIn("frame-ancestors 'none'",self.client.get("/").headers["content-security-policy"])
            with patch.object(common.requests,"Session") as factory:
                client=factory.return_value.__enter__.return_value
                client.request.return_value=Mock(status_code=302)
                self.assertRaises(common.GitError,common.git,"pulls/12")
                self.assertFalse(client.trust_env)
                self.assertFalse(client.request.call_args.kwargs["allow_redirects"])
                self.assertEqual(client.request.call_args.args[1],url+"/api/v1/repos/"+self.cfg["repo"]+"/pulls/12")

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
