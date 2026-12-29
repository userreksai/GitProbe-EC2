"""Offline tests for the product split, multi-account access, change locks and account onboarding."""
import copy, contextlib, hashlib, io, json, sqlite3, tempfile, threading, time, types, unittest
from pathlib import Path
from unittest.mock import Mock, patch
from botocore.exceptions import WaiterError
from botocore.exceptions import ClientError
import admin, api, common, hk06, onboard, ops, policy, products, resources, setup_session, stack, upgrade_backend as ub, upload
# Imported as a module, so unittest does not collect its tests a second time here.
import test_flow
from test_flow import SHA, aws, fixture

PORTAL="https://portal.example.org"
PEM="-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
UID="00000000-0000-4000-8000-00000000000"


def demo_product():
    """A second product with a change action, as RDS or IAM will have."""
    p=types.ModuleType("products.demo")
    def validate(action,params,inv,current=None):
        policy.require((action=="demo.resize.v1")==(current is not None))
        policy.require(set(params)=={"size"})
        return {"from":current and current["size"],"to":params["size"]}
    p.__dict__.update(NAME="demo",LABEL="DEMO",FORM="form.html",CREATE="demo.create.v1",
        ACTIONS={"demo.create.v1":"create","demo.resize.v1":"change"},check_policy=lambda p:None,
        inventory=lambda client,p:{"zone":client("demo") and "a"},validate=validate,
        check_ticket=lambda t,p,inv:policy.require(t["policy"]==policy.digest(p)),
        title=lambda d:"demo",cloud_id=lambda r:r["instance"])
    return p


class Generic(test_flow.Flow):
    # Reuse the fixture only, not the inherited tests.
    def setUp(self):
        super().setUp()
        t=copy.deepcopy(self.t)
        t.update(product="demo",state="demo-state")
        t["policy"]["id"]="hk-demo"
        t["query"]["profile"],t["upload"]["profile"]="demo-query","demo-upload"
        self.cfg["targets"].append(t)
        self.demo=demo_product()
        self.enterContext(patch.object(products,"NAMES",("ec2","demo")))
        self.enterContext(patch.dict("sys.modules",{"products.demo":self.demo}))
        self.save()

    def save(self):
        (common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))

    def post(self,key,**body):
        return self.client.post(self.url,json=body,headers={"Idempotency-Key":key*32})

    def row(self,rid):
        with common.db() as c:
            return c.execute("SELECT * FROM jobs WHERE id=?",(rid,)).fetchone()

    def seen(self,body):
        """The body with the version that the preview returned."""
        r=self.client.post("/api/v2/preview",json={k:v for k,v in body.items() if k!="resource_version"})
        self.assertEqual(r.status_code,200,r.text)
        return dict(body,resource_version=r.json()["resource_version"])

    def finish(self,rid,**kw):
        api.change(self.row(rid),stage="done",result=policy.encode(dict(instance="d-1",module="m1",**kw)).decode())

    def items(self):
        return self.client.get("/api/v2/resources").json()

    def test_products_do_not_mix(self):
        self.assertEqual(self.post("1",target="hk-demo",params=self.d).status_code,409)
        self.assertEqual(self.post("1",target="hk-demo",action="ec2.create.v1",params=self.d).status_code,409)
        self.assertEqual(self.post("1",target="hk-test",action="demo.create.v1",params={"size":1}).status_code,409)
        for action in ("ec2.delete.v1","rds.create.v1","os.path",7,None):
            self.assertEqual(self.post("1",target="hk-test",action=action,params=self.d).status_code,409,action)
        rows={t["id"]:t["product"] for t in self.client.get("/api/v2/targets").json()["targets"]}
        self.assertEqual(rows,{"hk-test":"ec2","hk-demo":"demo"})

    def test_ec2_ticket_is_unchanged(self):
        rid=self.post("1",target="hk-test",params=self.d).json()["id"]
        t=json.loads(self.row(rid)["ticket"])
        self.assertEqual(set(t),set("id action user created target policy params".split()))
        policy.check_ticket(t,self.p,self.inv)

    def test_delivery_by_product(self):
        rid=self.post("1",target="hk-demo",params={"size":1}).json()["id"]
        t=json.loads(self.row(rid)["ticket"])
        self.ec2.put_object.return_value={"VersionId":"v1"}
        with patch.object(upload,"session",return_value=self.aws),patch.object(upload,"merged"):
            upload.deliver(dict(ticket=t,pr=1,sha=SHA))
            self.assertEqual(self.ec2.put_object.call_args.kwargs["Key"],"demo/source.zip")
            forged=dict(t,action="ec2.create.v1",id="e"*32)
            self.assertRaises(policy.Denied,upload.deliver,dict(ticket=forged,pr=1,sha=SHA))
        self.ec2.put_object.assert_called_once()
        with patch.object(api,"git",side_effect=[None,{"commit":{"sha":"a"*40}},[],{"number":3}]) as git:
            api.publish(t)
        self.assertEqual(git.call_args.args[1]["head"],"demo/"+rid)

    def test_change_lock(self):
        rid=self.post("1",target="hk-demo",params={"size":1}).json()["id"]
        self.assertEqual(self.items(),[])
        resize=dict(target="hk-demo",action="demo.resize.v1",resource=rid,params={"size":2})
        self.assertEqual(self.post("2",**resize).status_code,409)
        self.finish(rid)
        item=self.items()[0]
        self.assertEqual((item["id"],item["cloud_id"],item["config"],item["busy"]),(rid,"d-1",{"size":1},False))
        with common.db() as c:
            r=c.execute("SELECT * FROM resources").fetchone()
        self.assertEqual((r["state_bucket"],r["state_key"],r["template"]),("demo-state","demo/"+rid+"/terraform.tfstate","m1"))
        for bad in [dict(resource="f"*32),dict(resource=None),dict(resource={"x":1}),dict(target="hk-test")]:
            self.assertEqual(self.post("3",**{**resize,**bad}).status_code,409,bad)
        self.assertEqual(self.post("3",**resize).status_code,409)
        resize=self.seen(resize)
        self.assertEqual(resize["resource_version"],rid)
        first=self.post("4",**resize)
        self.assertEqual(first.status_code,200,first.text)
        self.assertEqual(self.post("4",**resize).json(),first.json())
        self.assertEqual(self.post("5",**resize).status_code,409)
        self.assertEqual(len(self.client.get(self.url).json()),2)
        job=first.json()["id"]
        # A rejected approval releases, a failed or blocked run keeps the lock.
        for stage,busy in [("applying",True),("failed",True),("blocked",True),("review_failed",False)]:
            api.change(self.row(job),stage=stage)
            self.assertEqual(self.items()[0]["busy"],busy,stage)
        # A late execution of the rejected request must not make it active without its lock.
        for late,advice in (("approval","拒绝"),("applying","执行结果"),("done","Terraform")):
            with common.db() as c:
                c.execute("UPDATE jobs SET due=0,delivered=? WHERE id=?",(int(time.time()),job))
                c.execute("UPDATE jobs SET due=9e12 WHERE id<>?",(job,))
            with patch.object(api,"advance",return_value=dict(stage=late,execution="late-1",result="{}")):
                self.assertTrue(api.cycle())
            self.assertEqual(self.row(job)["stage"],"review_failed")
            self.assertRegex(self.row(job)["err"],"late-1.*"+advice)
        again=self.post("6",**resize).json()["id"]
        api.change(self.row(job),stage="closed")
        self.assertTrue(self.items()[0]["busy"])
        self.finish(again)
        self.assertEqual((self.items()[0]["config"],self.items()[0]["busy"]),({"size":2},False))
        # Another change finished after this preview.
        r=self.post("7",**resize)
        self.assertEqual((r.status_code,r.json()["detail"]),(409,"资源配置在预览后已更新，请重新预览后提交"))
        self.assertEqual(self.post("8",target="hk-demo",params={"size":1},resource_version=rid).status_code,409)

    def test_unlock_needs_a_stopped_job(self):
        rid=self.post("1",target="hk-demo",params={"size":1}).json()["id"]
        self.finish(rid)
        job=self.post("2",**self.seen(dict(target="hk-demo",action="demo.resize.v1",resource=rid,params={"size":2}))).json()["id"]
        db=common.STATE/"jobs.sqlite"
        self.assertRaises(policy.Denied,admin.locks,db,rid,lambda _:"UNLOCK")
        api.change(self.row(job),stage="failed")
        self.assertRaises(policy.Denied,admin.locks,db,rid,lambda _:"no")
        self.assertTrue(self.items()[0]["busy"])
        admin.locks(db,rid,lambda _:"UNLOCK")
        self.assertFalse(self.items()[0]["busy"])
        with common.db() as c:
            c.execute("UPDATE jobs SET version='v1' WHERE id=?",(job,))
        self.assertRaisesRegex(policy.Denied,"已释放锁",admin.recheck,db,job,lambda _:"RECHECK")

    def test_minimal_product(self):
        """RDS or IAM may leave out fields that only EC2 uses."""
        p=self.cfg["targets"][-1]["policy"]
        for k in ("app","environment","site"):
            p.pop(k)
        self.save()
        rows={t["id"]:t for t in self.client.get("/api/v2/targets").json()["targets"]}
        self.assertEqual((rows["hk-demo"]["site"],rows["hk-test"]["site"]),("",self.p["site"]))
        del self.demo.cloud_id,self.demo.LABEL
        self.assertRaisesRegex(policy.Denied,"LABEL cloud_id",products.get,"demo")

    def test_pending_shows_every_user(self):
        rid=self.post("1",target="hk-test",params=self.d).json()["id"]
        with contextlib.redirect_stdout(io.StringIO()) as log:
            admin.pending(common.STATE/"jobs.sqlite")
        self.assertIn(rid+" hk-test pending",log.getvalue())

    def test_old_deliveries_are_indexed_once(self):
        rid=self.post("1",target="hk-test",params=self.d).json()["id"]
        with common.db() as c:
            c.execute("DROP TABLE resources")
            c.execute("UPDATE jobs SET stage='done',result=?",(json.dumps(dict(instance="i-old",private_ip="10.0.0.9")),))
        api.init()
        self.t["state"]="hk-state"
        self.save()
        api.init()
        with common.db() as c:
            rows=c.execute("SELECT * FROM resources").fetchall()
        self.assertEqual([(r["id"],r["cloud_id"],r["state_bucket"],r["state_key"]) for r in rows],
                         [(rid,"i-old","hk-state","ec2/"+rid+"/terraform.tfstate")])
        self.assertNotIn("snapshot",json.loads(rows[0]["config"]))

    def login(self):
        http=self.enterContext(patch.object(api.requests,"Session")).return_value.__enter__.return_value
        http.get.return_value.status_code=200
        self.who=dict(email="",isAnonymous=False,isEnabled=True)
        http.get.return_value.json.return_value={"data":self.who}

    def call(self,email,path,**kw):
        self.who["email"]=email
        h={"Host":"portal.example.org","Origin":PORTAL,"X-GitProbe-UI":"ec2","Cookie":"SESSION=aaaaaaaa",
           "X-GitProbe-Viewer":email,"Expected-Merge":"auto","Idempotency-Key":kw.pop("key","1")*32}
        return self.client.request("POST" if kw else "GET","/gitprobe-ec2/api/v2/"+path,headers=h,**kw)

    def test_accounts_per_user(self):
        second=copy.deepcopy(self.t)
        second["policy"]["id"]="jp-test"
        self.cfg["targets"].append(second)
        one,two="one@example.org=ops.hk","two@example.org=ops.two"
        setup_session.configure(self.cfg,"hk-test",PORTAL,8890,[one,two])
        setup_session.configure(self.cfg,"jp-test",PORTAL,8890,[one])
        sc=self.cfg["appsmith_session"]
        self.assertEqual(sc["targets"],{"hk-test":["one@example.org","two@example.org"],"jp-test":["one@example.org"]})
        self.assertRaises(ValueError,setup_session.configure,self.cfg,"jp-test",PORTAL,8890,["new@example.org=ops.hk"])
        self.assertRaises(ValueError,setup_session.configure,self.cfg,"jp-test",PORTAL,8890,["one@example.org=ops.new"])
        self.assertRaises(ValueError,setup_session.configure,self.cfg,"jp-test","https://other.example.org",8890,[one])
        self.save()
        self.login()
        ids=lambda who:[t["id"] for t in self.call(who,"targets").json()["targets"]]
        self.assertEqual(ids("one@example.org"),["hk-test","jp-test"])
        self.assertEqual(ids("two@example.org"),["hk-test"])
        self.assertEqual(self.call("two@example.org","options/jp-test").status_code,409)
        inv=self.call("one@example.org","options/jp-test").json()
        body=dict(target="jp-test",params=dict(self.d,snapshot=inv["snapshot"]))
        self.assertEqual(self.call("two@example.org","requests",json=body).status_code,409)
        self.assertEqual(self.call("two@example.org","preview",json=body).status_code,409)
        made=self.call("one@example.org","requests",json=body)
        self.assertEqual(made.status_code,200,made.text)
        self.assertEqual(len(self.call("one@example.org","requests").json()),1)
        self.assertEqual(self.call("two@example.org","requests").json(),[])
        # Withdrawing one account stops its pending request and keeps the other account.
        row=self.row(made.json()["id"])
        sc["targets"]["jp-test"]=[]
        self.save()
        self.assertRaises(policy.Denied,api.advance,row)
        self.assertEqual(ids("one@example.org"),["hk-test"])

    def test_saved_single_target_session_still_works(self):
        self.t["auto_merge"]=True
        self.cfg["appsmith_session"]=dict(target="hk-test",origin=PORTAL,port=8890,users={"one@example.org":"ops.hk"})
        self.save()
        self.login()
        self.assertEqual([t["id"] for t in self.call("one@example.org","targets").json()["targets"]],["hk-test"])
        self.assertEqual(common.grants(self.cfg),{"one@example.org":("ops.hk",{"hk-test"})})

    def test_add_account(self):
        root=common.ROOT
        p=copy.deepcopy(self.p)
        p.update(id="jp-prod",account="222233334444",region="ap-northeast-1")
        def line(p,**kw):
            arn="arn:aws:rolesanywhere:"+p["region"]+":"+p["account"]+":profile/"+UID+"0"
            out=dict(QueryProfile=arn,UploadProfile=arn,QueryRole="q",UploadRole="u",QueryAnchorId=UID+"1",UploadAnchorId=UID+"2",
                     Inbox="jp-inbox",State="jp-state",Pipeline="jp-pipe",PolicyHash=policy.digest(p))
            return admin.pack(dict(product="ec2",policy=p,outputs={**out,**kw}))
        admin.add(root,line(p))
        t=common.target("jp-prod")
        self.assertEqual((t["inbox"],t["state"],t["auto_merge"],t["query"]["profile"]),("jp-inbox","jp-state",True,"ec2-jp-prod-query"))
        self.assertEqual(common.target("hk-test")["policy"],self.p)
        text=(root/"query.config").read_text()
        self.assertIn("trust-anchor/"+UID+"1",text)
        self.assertNotIn(UID+"2",text)
        admin.add(root,line(p),lambda _:self.fail("same policy needs no confirmation"))
        bigger=dict(p,max_disk=200,revision=2)
        self.assertRaises(policy.Denied,admin.add,root,line(bigger),lambda _:"no")
        self.assertEqual(common.target("jp-prod")["policy"]["max_disk"],100)
        admin.add(root,line(bigger),lambda _:"jp-prod")
        self.assertEqual(common.target("jp-prod")["policy"]["max_disk"],200)
        self.assertRaises(policy.Denied,admin.add,root,line(dict(p,account="333344445555")))
        self.assertRaises(policy.Denied,admin.add,root,line(p,PolicyHash="0"*64))
        # A disabled target still belongs to its account.
        self.cfg=json.loads((root/"catalog.json").read_text(encoding="utf8"))
        next(t for t in self.cfg["targets"] if t["policy"]["id"]=="jp-prod")["enabled"]=False
        self.save()
        self.assertRaises(policy.Denied,admin.add,root,line(dict(p,account="333344445555")))
        for broken in (line(p)[:-9],"!!",admin.pack([1]),""):
            self.assertRaises(policy.Denied,admin.add,root,broken)


    def binding(self,p,**kw):
        arn="arn:aws:rolesanywhere:"+p["region"]+":"+p["account"]+":profile/"+UID+"0"
        return admin.pack(dict(product="ec2",policy=p,outputs=dict(QueryProfile=arn,UploadProfile=arn,QueryRole="q",UploadRole="u",
            QueryAnchorId=UID+"1",UploadAnchorId=UID+"2",Inbox="an-inbox",State="a-state",Pipeline="pipe",PolicyHash=policy.digest(p))))

    def test_profiles_never_overlap(self):
        root=common.ROOT
        admin.add(root,self.binding(self.p))
        admin.add(root,self.binding(dict(copy.deepcopy(self.p),id="hk",account="222233334444")))
        a,b=common.target("hk-test"),common.target("hk")
        text=(root/"query.config").read_text()
        for t in (a,b):
            self.assertIn("arn:aws:iam::"+t["policy"]["account"]+":role/q",admin.section_of(text,t["query"]["profile"]))
        self.assertEqual(a["query"]["profile"],"ec2-hk-query")
        self.assertNotEqual(a["query"]["profile"],b["query"]["profile"])

    def test_certificate_folder_is_kept(self):
        root=common.ROOT
        admin.add(root,self.binding(self.p))
        f=root/"query.config"
        f.write_text(f.read_text().replace("/etc/gitprobe-query/","/etc/gitprobe-query/hk/"))
        admin.add(root,self.binding(self.p))
        self.assertEqual(f.read_text().count("/etc/gitprobe-query/hk/query."),2)

    def test_failed_registration_changes_nothing(self):
        root=common.ROOT
        admin.add(root,self.binding(self.p))
        files=[root/n for n in ("catalog.json","query.config","upload.config")]
        before=[f.read_bytes() for f in files]
        real=ops.replace
        def broken(path,data,mode=0o644):
            if path.name=="catalog.json" and data!=before[0]:
                raise OSError("disk full")
            real(path,data,mode)
        with patch.object(ops,"replace",broken):
            self.assertRaises(OSError,admin.add,root,self.binding(dict(copy.deepcopy(self.p),id="jp",account="222233334444")))
        self.assertEqual([f.read_bytes() for f in files],before)

    def test_registration_fills_state_bucket(self):
        rid=self.post("1",target="hk-test",params=self.d).json()["id"]
        self.finish(rid)
        admin.add(common.ROOT,self.binding(self.p),db=common.STATE/"jobs.sqlite")
        with common.db() as c:
            self.assertEqual(c.execute("SELECT state_bucket FROM resources").fetchone()[0],"a-state")

    def test_plan_belongs_to_one_target(self):
        cfg=dict(targets=[self.t,dict(copy.deepcopy(self.t),policy=dict(self.p,id="jp-test",account="222233334444"))])
        self.assertNotEqual(setup_session.bind(cfg,"hk-test"),setup_session.bind(cfg,"jp-test"))
        self.assertNotEqual(setup_session.stage("hk-test"),setup_session.stage("jp-test"))
        self.assertRaises(ValueError,setup_session.stage,"../x")
        self.assertRaises(ValueError,setup_session.select,cfg,None)
        self.assertEqual(setup_session.select(dict(targets=[self.t]),None),"hk-test")

    def test_stale_change_and_other_applicant(self):
        rid=self.post("1",target="hk-demo",params={"size":1}).json()["id"]
        self.finish(rid)
        resize=self.seen(dict(target="hk-demo",action="demo.resize.v1",resource=rid,params={"size":2}))
        def finished_meanwhile(*_):
            with common.db() as c:
                c.execute("UPDATE resources SET last_request=?",("f"*32,))
            return {}
        with patch.object(api,"get_options",finished_meanwhile):
            r=self.post("2",**resize)
        self.assertEqual((r.status_code,r.json()["detail"]),(409,"资源配置刚被更新，请重新预览后提交"))
        self.assertFalse(self.items()[0]["busy"])
        # The same login mapped to another applicant does not inherit resources.
        with common.db() as c:
            c.execute("UPDATE resources SET applicant='ops.old'")
        self.assertEqual(self.items(),[])
        self.assertEqual(self.post("3",**resize).status_code,409)

    def test_two_threads_one_lock(self):
        rid=self.post("1",target="hk-demo",params={"size":1}).json()["id"]
        self.finish(rid)
        gate=threading.Barrier(2,timeout=10)
        def options(t):
            gate.wait()
            return {}
        out=[]
        def submit(key):
            try:
                out.append(api.save_request(dict(target="hk-demo",action="demo.resize.v1",resource=rid,resource_version=rid,params={"size":2}),key*32,"ops.hk",None,"ops.hk"))
            except policy.Denied:
                out.append(None)
            except Exception as e:
                out.append(e)
        with patch.object(api,"get_options",options):
            ts=[threading.Thread(target=submit,args=(k,)) for k in "23"]
            [t.start() for t in ts]
            [t.join() for t in ts]
        self.assertEqual(len(out),2)
        self.assertEqual(out.count(None),1,out)
        self.assertTrue(any(isinstance(x,dict) for x in out),out)

    def delivered(self,runs,ago=0):
        """One delivered request. runs maps execution id -> (status, last stage, stage status)."""
        rid=self.post("1",target="hk-test",params=self.d).json()["id"]
        with common.db() as c:
            c.execute("UPDATE jobs SET stage='queued',version='v1',sha=?,delivered=?",(SHA,int(time.time())-ago))
        self.runs(rid,runs)
        return rid

    def runs(self,rid,runs):
        e=self.ec2
        e.list_pipeline_executions.return_value={"pipelineExecutionSummaries":[dict(pipelineExecutionId=k,
            sourceRevisions=[dict(actionName="Source",revisionId="v1")]) for k in runs]}
        e.get_pipeline_execution.side_effect=lambda pipelineName,pipelineExecutionId:{"pipelineExecution":{"status":runs[pipelineExecutionId][0]}}
        e.list_action_executions.side_effect=lambda pipelineName,filter:{"actionExecutionDetails":[
            dict(startTime=1,stageName=runs[filter["pipelineExecutionId"]][1],status=runs[filter["pipelineExecutionId"]][2])]}
        won=next((k for k,v in runs.items() if v[0]=="Succeeded"),None)
        e.get_object.side_effect=lambda **kw:{"Body":io.BytesIO(policy.encode(dict(request=rid,sha=SHA,execution=won,instance="i-1",private_ip="10.0.0.1")))}

    def test_repeated_executions(self):
        no,wait=("Failed","Review","Failed"),("InProgress","Review","InProgress")
        rid=self.delivered({"A":no,"B":wait})
        api.cycle()
        self.assertEqual((self.row(rid)["stage"],self.row(rid)["execution"]),("approval","B"))
        for runs,stage,run in [({"A":no,"B":("InProgress","Apply","InProgress")},"applying","B"),
                ({"A":no,"B":("Failed","Apply","Failed")},"failed","B"),({"A":no,"B":no},"review_failed","A"),
                ({"A":("Failed","Apply","Failed"),"B":("Succeeded","Apply","Succeeded")},"done","B")]:
            self.runs(rid,runs)
            out=api.follow(self.row(rid),json.loads(self.row(rid)["ticket"]))
            self.assertEqual((out["stage"],out["execution"] if stage!="review_failed" else "A"),(stage,run))

    def test_rejected_request_is_watched_for_late_events(self):
        no=("Failed","Review","Failed")
        rid=self.delivered({"A":no})
        api.cycle()
        self.assertEqual(self.row(rid)["stage"],"review_failed")
        self.assertFalse(api.cycle())
        with common.db() as c:
            c.execute("UPDATE jobs SET due=0")
        self.runs(rid,{"A":no,"B":("InProgress","Review","InProgress")})
        api.cycle()
        self.assertEqual(self.row(rid)["stage"],"approval")

    def test_policy_change_keeps_following(self):
        rid=self.delivered({"A":("Succeeded","Apply","Succeeded")})
        self.p["revision"]+=1
        self.t["enabled"]=False
        self.save()
        api.cycle()
        self.assertEqual(self.row(rid)["stage"],"done")

    def test_missing_execution(self):
        rid=self.delivered({})
        api.cycle()
        self.assertEqual((self.row(rid)["stage"],self.row(rid)["err"]),("queued",""))
        for ago,stage in ((2000,"queued"),(26*3600,"blocked")):
            with common.db() as c:
                c.execute("UPDATE jobs SET due=0,delivered=?",(int(time.time())-ago,))
            api.cycle()
            self.assertEqual(self.row(rid)["stage"],stage)
            self.assertTrue(self.row(rid)["err"])
        db=common.STATE/"jobs.sqlite"
        self.assertRaises(policy.Denied,admin.recheck,db,rid,lambda _:"")
        admin.recheck(db,rid,lambda _:"RECHECK")
        self.runs(rid,{"A":("InProgress","Plan","InProgress")})
        api.cycle()
        self.assertEqual(self.row(rid)["stage"],"planning")
        self.assertRaises(policy.Denied,admin.recheck,db,rid,lambda _:"RECHECK")

    def test_lost_upload_reply_is_not_sent_twice(self):
        rid=self.post("1",target="hk-test",params=self.d).json()["id"]
        data=dict(ticket=json.loads(self.row(rid)["ticket"]),pr=1,sha=SHA)
        sent=[]
        def lost(**kw):
            sent.append(kw["Body"])
            raise TimeoutError()
        self.ec2.put_object.side_effect=lost
        with patch.object(upload,"session",return_value=self.aws),patch.object(upload,"merged"):
            self.assertRaises(TimeoutError,upload.deliver,data)
            # An older service must not find a delivery without a version after a rollback.
            with upload.db() as c:
                self.assertEqual(c.execute("SELECT count(*) FROM deliveries").fetchone()[0],0)
            tag='"'+hashlib.md5(sent[0]).hexdigest()+'"'
            self.ec2.get_paginator.return_value.paginate.return_value=[{"Versions":[
                dict(Key="ec2/source.zip",ETag='"x"',VersionId="v9"),dict(Key="ec2/source.zip",ETag=tag,VersionId="v8")]}]
            self.assertEqual(upload.deliver(data),"v8")
            self.assertEqual(upload.deliver(data),"v8")
        self.assertEqual(len(sent),1)


for name in [n for n in dir(test_flow.Flow) if n.startswith("test_")]:
    setattr(Generic,name,None)


class Cloud:
    """In-memory CloudFormation and the services read by the checks."""
    def __init__(self,p,params,template):
        self.p,self.params,self.template=p,params,template
        self.changes=[dict(ResourceChange=dict(Action="Modify",LogicalResourceId="Pipeline",ResourceType="AWS::CodePipeline::Pipeline",Replacement="False"))]
        self.sent=None
        self.mode="PARALLEL"
        self.status="UPDATE_COMPLETE"
        self.over={}
        self.cn=None
        self.stuck=False

    def stack(self):
        arn="arn:aws:rolesanywhere:"+self.p["region"]+":"+self.p["account"]+":profile/"+UID
        out=dict(PolicyHash=policy.digest(self.p),Pipeline="pipe",Inbox="in",State="st",Artifacts="ar",QueryRole="q",UploadRole="u",
                 QueryProfile=arn+"3",UploadProfile=arn+"4",QueryAnchorId=UID+"1",UploadAnchorId=UID+"2",PlanProject="plan",ApplyProject="apply")
        return dict(StackName="gitprobe-ec2-hk",StackStatus=self.status,
            Outputs=[dict(OutputKey=k,OutputValue=v) for k,v in out.items()],
            Parameters=[dict(ParameterKey=k,ParameterValue=v) for k,v in self.params.items()])

    def __call__(self,name,**kw):
        """Answers as AWS would for a correct stack. over replaces one method of one service."""
        m=Mock()
        t=self.template["Resources"]
        if name=="cloudformation":
            m.get_paginator.return_value.paginate.side_effect=lambda **kw:[{"Stacks":[self.stack()]}]
            m.describe_stacks.side_effect=lambda **kw:{"Stacks":[self.stack()]}
            m.get_template.return_value={"TemplateBody":self.template}
            m.create_change_set.side_effect=lambda **kw:setattr(self,"sent",kw)
            m.describe_change_set.return_value={"Changes":self.changes}
            def execute(**kw):
                if not self.stuck:
                    self.params={**self.params,**{x["ParameterKey"]:x["ParameterValue"] for x in self.sent["Parameters"] if "ParameterValue" in x}}
            m.execute_change_set.side_effect=execute
            m.describe_stack_resource.return_value={"StackResourceDetail":{"PhysicalResourceId":"rule"}}
        elif name=="codepipeline":
            stages=[]
            for x in copy.deepcopy(t["Pipeline"]["Properties"]["Stages"]):
                a=x["Actions"][0]
                c=a["Configuration"]
                if "S3Bucket" in c:
                    c["S3Bucket"]="in"
                if "ProjectName" in c:
                    c["ProjectName"]=c["ProjectName"]["Ref"].lower()
                d=dict(name=a["Name"],configuration=c,actionTypeId={k.lower():v for k,v in a["ActionTypeId"].items()})
                if "TimeoutInMinutes" in a:
                    d["timeoutInMinutes"]=a["TimeoutInMinutes"]
                stages.append(dict(name=x["Name"],actions=[d]))
            m.get_pipeline.return_value={"pipeline":dict(pipelineType="V2",executionMode=self.mode,stages=stages)}
            m.get_paginator.return_value.paginate.return_value=[{"pipelineExecutionSummaries":[]}]
        elif name=="s3":
            m.get_bucket_versioning.return_value={"Status":"Enabled"}
            m.get_bucket_encryption.return_value={"ServerSideEncryptionConfiguration":{"Rules":[1]}}
            m.get_public_access_block.return_value={"PublicAccessBlockConfiguration":dict(a=True,b=True)}
            m.get_bucket_notification_configuration.return_value={"EventBridgeConfiguration":{}}
        elif name=="rolesanywhere":
            m.get_trust_anchor.return_value={"trustAnchor":dict(enabled=True,source=dict(sourceType="CERTIFICATE_BUNDLE",sourceData=dict(x509CertificateData=PEM)))}
            m.get_profile.side_effect=lambda profileId:{"profile":dict(enabled=True,
                roleArns=["arn:aws:iam::"+self.p["account"]+":role/"+("q" if profileId[-1]=="3" else "u")])}
        elif name=="iam":
            def role(RoleName):
                k="Query" if RoleName=="q" else "Upload"
                doc=copy.deepcopy(t[k+"Role"]["Properties"]["AssumeRolePolicyDocument"])
                doc["Statement"][0]["Condition"]={"ArnEquals":{"aws:SourceArn":"arn:aws:rolesanywhere:"+self.p["region"]+":"+self.p["account"]
                    +":trust-anchor/"+UID+("1" if k=="Query" else "2")},
                    "StringEquals":{"aws:SourceAccount":self.p["account"],"aws:PrincipalTag/x509Subject/CN":[self.cn or self.params[k+"CN"]]}}
                return {"Role":{"AssumeRolePolicyDocument":doc}}
            m.get_role.side_effect=role
            m.list_role_policies.return_value={"PolicyNames":["ec2request"]}
            m.list_attached_role_policies.return_value={"AttachedPolicies":[]}
        elif name=="events":
            pattern=json.loads(json.dumps(t["Trigger"]["Properties"]["EventPattern"]).replace('{"Ref": "Inbox"}','"in"'))
            m.describe_rule.return_value={"State":"ENABLED","EventPattern":json.dumps(pattern)}
            m.list_targets_by_rule.return_value={"Targets":[dict(Id="ec2",Arn="arn:aws:codepipeline:"+self.p["region"]+":"+self.p["account"]+":pipe",
                RoleArn="arn",InputTransformer=t["Trigger"]["Properties"]["Targets"][0]["InputTransformer"])]}
        elif name=="ec2":
            m=aws()
        elif name=="cloudtrail":
            m.describe_trails.return_value={"trailList":[{"TrailARN":"t","HomeRegion":self.p["region"]}]}
            m.get_trail_status.return_value={"IsLogging":True}
            m.get_event_selectors.return_value={"EventSelectors":[dict(IncludeManagementEvents=True,ReadWriteType="All")]}
        elif name=="sts":
            m.get_caller_identity.return_value={"Account":self.p["account"]}
        for (service,method),change in self.over.items():
            if service==name:
                f=getattr(m,method)
                value=copy.deepcopy(f.side_effect("q") if f.side_effect else f.return_value)
                f.side_effect=None
                f.return_value=change(value) or value
        return m


class Onboard(unittest.TestCase):
    def setUp(self):
        self.p=fixture()["targets"][0]["policy"]
        self.p["types"]=["t3.micro"]
        self.params=dict(EnableApply="true",QueryAnchorId=UID+"1",UploadAnchorId=UID+"2",QueryCN="git-query-01",UploadCN="git-upload-01")
        self.cloud=Cloud(self.p,self.params,stack.build({"policy":self.p}))
        self.log=self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_policy_is_read_back(self):
        cfn=self.cloud("cloudformation")
        s=onboard.find(cfn,None)
        self.assertEqual(onboard.saved_policy(cfn,s),self.p)
        cfn.get_template.return_value={"TemplateBody":json.dumps(stack.build({"policy":dict(self.p,max_disk=50)}))}
        self.assertRaises(policy.Denied,onboard.saved_policy,cfn,s)

    def test_update_keeps_parameters(self):
        cfn=self.cloud("cloudformation")
        tpl=stack.build({"policy":self.p})
        self.assertTrue(onboard.deploy(cfn,"gitprobe-ec2-hk",tpl,{},self.cloud.stack(),lambda _:"DEPLOY"))
        sent={x["ParameterKey"]:x for x in self.cloud.sent["Parameters"]}
        self.assertEqual(set(sent),set(self.params))
        self.assertTrue(all(x.get("UsePreviousValue") for x in sent.values()))
        cfn.execute_change_set.assert_called_once()

    def test_cancel_and_replacement(self):
        tpl=stack.build({"policy":self.p})
        cfn=self.cloud("cloudformation")
        self.assertRaises(policy.Denied,onboard.deploy,cfn,"s",tpl,{},self.cloud.stack(),lambda _:"")
        self.cloud.changes[0]["ResourceChange"]["Replacement"]="True"
        self.assertRaises(policy.Denied,onboard.deploy,cfn,"s",tpl,{},self.cloud.stack(),lambda _:self.fail("no prompt"))
        for kw in (dict(Replacement=None),dict(Replacement="Conditional"),dict(Replacement="False",Action="Dynamic"),dict(Action="Remove")):
            self.cloud.changes[0]["ResourceChange"].update(kw)
            self.assertRaises(policy.Denied,onboard.deploy,cfn,"s",tpl,{},self.cloud.stack(),lambda _:self.fail("no prompt"))
        cfn.execute_change_set.assert_not_called()
        self.assertEqual(cfn.delete_change_set.call_count,6)

    def test_idle_is_checked_again_after_confirmation(self):
        cfn=self.cloud("cloudformation")
        order=[]
        def busy():
            order.append("guard")
            raise policy.Denied("busy")
        self.assertRaises(policy.Denied,onboard.deploy,cfn,"s",stack.build({"policy":self.p}),{},self.cloud.stack(),
                          lambda _:order.append("ask") or "DEPLOY",busy)
        self.assertEqual(order,["ask","guard"])
        cfn.execute_change_set.assert_not_called()
        cfn.delete_change_set.assert_called_once()

    def test_unfinished_stack(self):
        cfn=self.cloud("cloudformation")
        for status in ("ROLLBACK_COMPLETE","CREATE_IN_PROGRESS","UPDATE_COMPLETE"):
            self.cloud.status=status
            self.assertRaisesRegex(policy.Denied,status,onboard.leftover,cfn,"gitprobe-ec2")
        self.cloud.status="REVIEW_IN_PROGRESS"
        onboard.leftover(cfn,"gitprobe-ec2")
        cfn.describe_stacks.side_effect=ClientError({"Error":{"Code":"ValidationError"}},"DescribeStacks")
        onboard.leftover(cfn,"gitprobe-ec2")

    def test_wait_timeout_is_not_a_failure(self):
        cfn=self.cloud("cloudformation")
        self.cloud.status="UPDATE_IN_PROGRESS"
        cfn.get_waiter.return_value.wait.side_effect=[None,WaiterError("x","y",{})]
        with self.assertRaisesRegex(policy.Denied,"仍在部署"):
            onboard.deploy(cfn,"s",stack.build({"policy":self.p}),{},self.cloud.stack(),lambda _:"DEPLOY")

    def test_waits_that_end_late(self):
        cfn=self.cloud("cloudformation")
        tpl=stack.build({"policy":self.p})
        cfn.get_waiter.return_value.wait.side_effect=[None,WaiterError("x","y",{})]
        self.assertTrue(onboard.deploy(cfn,"s",tpl,{},self.cloud.stack(),lambda _:"DEPLOY"))
        cfn.get_waiter.return_value.wait.side_effect=WaiterError("x","y",{})
        cfn.describe_change_set.return_value={"Status":"CREATE_IN_PROGRESS"}
        self.assertRaisesRegex(policy.Denied,"仍在生成",onboard.deploy,cfn,"s",tpl,{},self.cloud.stack())
        cfn.describe_change_set.return_value={"Status":"CREATE_COMPLETE","ExecutionStatus":"AVAILABLE","Changes":self.cloud.changes}
        self.assertRaisesRegex(policy.Denied,"已取消",onboard.deploy,cfn,"s",tpl,{},self.cloud.stack(),lambda _:"")
        cfn.get_waiter.return_value.wait.side_effect=[WaiterError("x","y",{}),None]
        cfn.delete_change_set.reset_mock()
        self.assertTrue(onboard.deploy(cfn,"s",tpl,{},self.cloud.stack(),lambda _:"DEPLOY"))
        cfn.delete_change_set.assert_not_called()

    def test_switch_is_read_back(self):
        self.cloud.stuck=True
        self.assertRaisesRegex(policy.Denied,"开关与要求不一致",self.run_main,"--apply","off")
        self.assertNotIn("admin.py add",self.log.getvalue())
        self.cloud.stuck=False
        self.run_main("--apply","off")
        self.assertIn("EnableApply = false",self.log.getvalue())
        self.assertIn("admin.py add",self.log.getvalue())

    def test_risky_updates_turn_creation_off(self):
        off=dict(ParameterKey="EnableApply",ParameterValue="false")
        self.cloud.mode="QUEUED"
        # The mocked pipeline stays QUEUED, so the check after the update fails.
        self.assertRaises(policy.Denied,self.run_main)
        self.assertIn(off,self.cloud.sent["Parameters"])
        self.cloud.mode="PARALLEL"
        self.cloud.params["EnableApply"]="true"
        self.cloud.sent=None
        for extra in (("--scope","account"),("--reselect",)):
            self.assertRaisesRegex(policy.Denied,"分两次",self.run_main,"--apply","on",*extra)
        self.assertIsNone(self.cloud.sent)
        with patch.object(onboard,"choose_policy",return_value=dict(self.p,revision=2)):
            self.assertRaises(policy.Denied,self.run_main,"--reselect")
        self.assertIn(off,self.cloud.sent["Parameters"])
        self.run_main()
        self.assertNotIn(off,self.cloud.sent["Parameters"])
        self.run_main("--check")
        self.assertIn("--region ap-east-1 --stack gitprobe-ec2-hk",self.log.getvalue())

    def test_rule_order_does_not_matter(self):
        a=dict(FromPort=22,IpRanges=[dict(CidrIp="10.0.0.0/8"),dict(CidrIp="10.1.0.0/16")])
        b=dict(FromPort=443,IpRanges=[])
        turned=[b,dict(a,IpRanges=a["IpRanges"][::-1])]
        same=lambda x,y:policy.digest(policy.unordered(x))==policy.digest(policy.unordered(y))
        self.assertTrue(same([a,b],turned))
        self.assertFalse(same([a,b],[a,dict(b,FromPort=80)]))
        ec2=aws()
        group=ec2.describe_security_groups.return_value["SecurityGroups"][0]
        seen=[]
        for rules in ([a,b],turned):
            group["IpPermissions"]=rules
            seen.append(policy.inventory(ec2,self.p)["snapshot"])
        self.assertEqual(*seen)

    def test_no_change(self):
        cfn=self.cloud("cloudformation")
        cfn.get_waiter.return_value.wait.side_effect=WaiterError("x","y",{})
        cfn.describe_change_set.return_value={"StatusReason":"The submitted information didn't contain changes."}
        self.assertFalse(onboard.deploy(cfn,"s",stack.build({"policy":self.p}),{},self.cloud.stack()))

    def test_checks(self):
        self.assertEqual(onboard.verify(self.cloud,self.cloud.stack(),self.p),[])
        self.cloud.mode="QUEUED"
        self.cloud.cn="git-upload-01"
        self.assertEqual(len(onboard.verify(self.cloud,self.cloud.stack(),self.p)),2)

    def test_checks_find_each_difference(self):
        def put(path,value):
            def change(d):
                for k in path[:-1]:
                    d=d[k]
                d[path[-1]]=value
            return change
        trust=("Role","AssumeRolePolicyDocument","Statement",0)
        extra=lambda d:d["pipeline"]["stages"][2]["actions"].append(d["pipeline"]["stages"][1]["actions"][0])
        cases=[
            ("codepipeline","get_pipeline",extra),
            ("codepipeline","get_pipeline",put(("pipeline","stages",2,"beforeEntry"),{"conditions":[{"result":"SKIP"}]})),
            ("codepipeline","get_pipeline",put(("pipeline","stages",2,"actions",0,"timeoutInMinutes"),10080)),
            ("codepipeline","get_pipeline",put(("pipeline","stages",3,"actions",0,"configuration","EnvironmentVariables"),"[]")),
            ("codepipeline","get_pipeline",put(("pipeline","stages",0,"actions",0,"configuration","S3Bucket"),"other")),
            ("iam","get_role",put((*trust,"Principal"),{"AWS":"*"})),
            ("iam","get_role",lambda d:d["Role"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]["StringEquals"].pop("aws:SourceAccount") and None),
            ("iam","list_attached_role_policies",put(("AttachedPolicies",),[1])),
            ("rolesanywhere","get_profile",put(("profile","roleArns"),["arn:aws:iam::1:role/x"])),
            ("s3","get_bucket_notification_configuration",lambda d:d.clear()),
            ("events","list_targets_by_rule",put(("Targets",),[])),
            ("events","list_targets_by_rule",put(("Targets",0,"InputTransformer"),{})),
            ("events","describe_rule",put(("EventPattern",),"{}")),
            ("ec2","describe_security_groups",put(("SecurityGroups",),[])),
            ("cloudtrail","get_event_selectors",put(("EventSelectors",0,"ReadWriteType"),"ReadOnly")),
            ("cloudtrail","get_trail_status",put(("LatestDeliveryError",),"AccessDenied"))]
        for service,method,change in cases:
            self.cloud.over={(service,method):change}
            self.assertTrue(onboard.verify(self.cloud,self.cloud.stack(),self.p),(service,method))

    def run_main(self,*args):
        with patch.object(onboard.boto3,"Session",return_value=Mock(region_name="ap-east-1",client=self.cloud)), \
                patch("sys.argv",["onboard.py",*args]), patch("sys.stdin",io.StringIO("DEPLOY\n")):
            onboard.main()

    def test_apply_needs_a_healthy_stack(self):
        self.cloud.over={("events","list_targets_by_rule"):lambda d:{"Targets":[]}}
        self.assertRaisesRegex(policy.Denied,"未开启实际创建",self.run_main,"--apply","on")
        self.assertIsNone(self.cloud.sent)
        self.assertRaises(policy.Denied,self.run_main,"--check")
        self.assertNotIn("--site",self.log.getvalue())
        self.cloud.over={}
        self.run_main("--apply","on")
        self.assertIn(dict(ParameterKey="EnableApply",ParameterValue="true"),self.cloud.sent["Parameters"])

    def test_busy_pipeline(self):
        cp=self.cloud("codepipeline")
        onboard.idle(cp,"pipe")
        cp.get_paginator.return_value.paginate.return_value=[{"pipelineExecutionSummaries":[dict(pipelineExecutionId="x",status="InProgress")]}]
        self.assertRaises(policy.Denied,onboard.idle,cp,"pipe")

    def test_same_command_for_an_existing_account(self):
        with patch.object(onboard.boto3,"Session",return_value=Mock(region_name="ap-east-1",client=self.cloud)), \
                patch("sys.argv",["onboard.py"]), patch("sys.stdin",io.StringIO("DEPLOY\n")):
            onboard.main()
        lines=self.log.getvalue().splitlines()
        site=next(l for l in lines if l.startswith("python3 onboard.py --site")).split("'")[1]
        self.assertEqual(onboard.site_params(site),dict(QueryCaPem=PEM,UploadCaPem=PEM,QueryCN="git-query-01",UploadCN="git-upload-01"))
        ecs=next(l for l in lines if "admin.py add" in l).split("'")[1]
        self.assertEqual(admin.unpack(ecs)["policy"],self.p)

    def test_new_account_from_choices_to_stack(self):
        from test_catalog import Catalog
        case=Catalog("test_from_live_options_to_disabled_stack")
        self.addCleanup(case.doCleanups)
        with contextlib.redirect_stdout(io.StringIO()):
            case.setUp()
        ec2=case.ec2
        args=types.SimpleNamespace(id="jp-prod",env="prod",users="ops.jp,ops.two",scope=None)
        with patch("builtins.input",side_effect=["1","1","1","1","/t3.","1","1"]):
            p=onboard.choose_policy(ec2,hk06.ACCOUNT,"ap-northeast-1",args)
        self.assertEqual((p["id"],p["site"],p["environment"],p["users"],p["revision"]),("jp-prod","jp","prod",["ops.jp","ops.two"],1))
        site=admin.pack(dict(QueryCaPem=PEM,UploadCaPem=PEM,QueryCN="git-query-01",UploadCN="git-upload-01"))
        cfn=self.cloud("cloudformation")
        onboard.deploy(cfn,"gitprobe-ec2",stack.build({"policy":p}),onboard.site_params(site),None,lambda _:"DEPLOY")
        self.assertEqual(self.cloud.sent["ChangeSetType"],"CREATE")
        self.assertEqual({x["ParameterKey"] for x in self.cloud.sent["Parameters"]},{"QueryCaPem","UploadCaPem","QueryCN","UploadCN"})

    def test_account_scope(self):
        from test_account import account_aws
        args=types.SimpleNamespace(id="jp-prod",env="prod",users="ops.jp",scope="account")
        p=onboard.choose_policy(account_aws(),self.p["account"],"ap-east-1",args)
        self.assertEqual((p["scope"],p["images"],p["types"],p["users"]),("account",{},[],["ops.jp"]))
        self.assertLess(len(policy.encode(stack.build({"policy":p}))),51200)
        # Reselecting keeps the scope and raises the revision.
        again=onboard.choose_policy(account_aws(),p["account"],p["region"],types.SimpleNamespace(scope=None),p)
        self.assertEqual((again["scope"],again["revision"]),("account",2))
        # A deployed account-wide stack passes the same checks and registers on the ECS.
        cloud=Cloud(p,self.params,stack.build({"policy":p}))
        with patch(__name__+".aws",account_aws):
            self.assertEqual(onboard.verify(cloud,cloud.stack(),p),[])
        self.assertEqual(onboard.saved_policy(cloud("cloudformation"),cloud.stack()),p)

    def test_site_rejects_keys(self):
        good=dict(QueryCaPem=PEM,UploadCaPem=PEM,QueryCN="a",UploadCN="b")
        for bad in (dict(QueryCaPem=PEM+"-----BEGIN PRIVATE KEY-----"),dict(UploadCN="a"),dict(extra=1)):
            self.assertRaises(policy.Denied,onboard.site_params,admin.pack({**good,**bad}))
        self.assertRaises(policy.Denied,onboard.site_params,None)

    def test_template(self):
        doc=stack.build({"policy":self.p})
        r=doc["Resources"]
        self.assertEqual(r["Pipeline"]["Properties"]["ExecutionMode"],"PARALLEL")
        self.assertEqual(r["QueryAnchor"]["Condition"],"NewQueryAnchor")
        self.assertEqual({k:doc["Parameters"][k]["Default"] for k in ("QueryCN","UploadCN","QueryAnchorId")},
                         dict(QueryCN="git-query-01",UploadCN="git-upload-01",QueryAnchorId=""))
        review=r["Pipeline"]["Properties"]["Stages"][2]["Actions"][0]
        self.assertLess(review["TimeoutInMinutes"],24*60)
        self.assertEqual(r["QueryAnchor"]["DeletionPolicy"],"RetainExceptOnCreate")
        pattern=doc["Parameters"]["QueryAnchorId"]["AllowedPattern"]
        for value,ok in ((UID+"1",True),("",True),("-"*36,False),("a"*36,False)):
            self.assertEqual(policy.matches(pattern,value),ok,value)
        text=json.dumps(doc)
        self.assertNotIn("AWS::IAM::AccessKey",text)
        self.assertNotIn("AWS::IAM::User",text)


class Published(unittest.TestCase):
    def test_files_on_the_hk_server(self):
        """Hashes read on the ECS host on 2026-12-29."""
        host={"admin.py":"2beb0098897dcf7d6c907c3afec885b5e35b2e91af859f7064a7891fe66f011f",
            "api.py":"746fc3acc8df32cb95c4ee03def96fc80b2b608bbe7f3204bbd15d3ba2aa4389",
            "appsmith.py":"c3e94b4b4465bd91fe58ccc0394720016cbac538ab7f24599099ae03e548d15a",
            "common.py":"be12914704374129b578df3942377fa1cfc55712cfafda5ad3b68831ef49dc7b",
            "git_endpoint.py":"0b8ef0f0f12a94a51affd2951d6cf21f82b56e486248f6ac5bb2a4e4e501ce89",
            "live_options.py":"197fb861c96753db93518b4349e9547c23f541b1f27d6d374b91fe21a96e960b",
            "policy.py":"da84cca223adbcfe582daace13251c4f3bf65a9d1319601d074da702bafb265f",
            "preflight.py":"724ecb2103b564342c23fa451f04a6b4ab4d4c4f22bc4ac47088acf62c0a8bfa",
            "runner.py":"4252fb1523116e2900d168b9edbf0ceb9b7498f1429a703693fbfada1fe5885d",
            "stack.py":"63c09f3fafc2f0d4cdc0be6447751a225442b1d95f74aa01360a943ee4bbda4f",
            "upload.py":"be7c6112c6cfd38768558c15f22e6ee00f39c5caf82a8824e8ef68fd6de73fb4",
            "form.html":"9cd5d05a61a2ddbc0d74f01967c74f94a01610a5d31f3b27a5e0581c5bf95f49",
            "main.tf":"bcb46ab6d61c94fb7219525a567fca389edc628df232377744293caadba4478f",
            "requirements.txt":ub.BASE["requirements.txt"]}
        with tempfile.TemporaryDirectory() as tmp:
            app=Path(tmp)
            for n in host:
                (app/n).write_bytes(n.encode())
            with patch.object(ub.up,"BACKUPS",app/"none"), \
                    patch.object(ub,"hashes",lambda files:{n:host[n] for n in files}):
                self.assertEqual(set(ub.plan(app)[0]),set(host))
                host["api.py"]="0"*64
                self.assertRaises(ValueError,ub.plan,app)


class Upgrade(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        self.app=root/"app"
        self.app.mkdir()
        self.old={k:("old "+k).encode() for k in ub.BASE}
        for k,v in self.old.items():
            (self.app/k).write_bytes(v)
        self.cfg=root/"catalog.json"
        self.catalog=dict(targets=[dict(enabled=True,policy=dict(id="hk",users=["ops.a"]))],appsmith_session=dict(target="hk",users={"a@x.org":"ops.a"}))
        self.cfg.write_text(json.dumps(self.catalog))
        (root/"query.config").write_bytes(b"q1")
        db=root/"jobs.sqlite"
        with contextlib.closing(sqlite3.connect(db)) as c, c:
            c.execute("CREATE TABLE jobs(id,owner,ticket,stage)")
        self.db=db
        newer={k:("newer "+k).encode() for k in ub.NEWER}
        self.newer=newer
        for k,v in [("BASE",ub.hashes(self.old)),("NEWER",ub.hashes(newer)),("CFG",self.cfg),("STATES",[db])]:
            self.enterContext(patch.object(ub,k,v))
        self.enterContext(patch.object(ub.up,"BACKUPS",root/"backups"))
        self.real_restart,self.real_paused=ub.restart,ub.paused
        self.restart=self.enterContext(patch.object(ub,"restart"))
        self.services=self.enterContext(patch.object(ub,"services"))
        self.paused=self.enterContext(patch.object(ub,"paused",return_value=False))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def folder(self):
        return ub.latest()[0]

    def test_install_and_rollback(self):
        before=self.cfg.read_bytes()
        ub.install(self.app,*ub.plan(self.app))
        new=ub.installed(self.app)
        self.assertEqual(set(new),{*ub.BASE,*ub.ADDED})
        self.assertTrue(list(self.folder().glob("*.sqlite")))
        self.assertEqual(ub.plan(self.app),(new,new))
        after=copy.deepcopy(self.catalog)
        after["targets"].append(dict(enabled=True,policy=dict(id="jp")))
        after["appsmith_session"]=dict(targets={"hk":[],"jp":["a@x.org"]},users={"a@x.org":"ops.a"})
        self.cfg.write_text(json.dumps(after))
        (self.cfg.parent/"query.config").write_bytes(b"q2")
        self.assertRaises(ValueError,ub.rollback,self.app,self.folder().name,lambda _:"")
        self.assertEqual(ub.installed(self.app),new)
        with contextlib.redirect_stdout(io.StringIO()) as log:
            ub.rollback(self.app,self.folder().name,lambda _:"RESTORE")
        self.assertIn("a@x.org ops.a hk",log.getvalue())
        self.services.assert_called_once_with("stop",ub.SERVICES)
        self.assertEqual(ub.installed(self.app),self.old)
        self.assertEqual((self.cfg.read_bytes(),(self.cfg.parent/"query.config").read_bytes()),(before,b"q1"))
        self.assertFalse((self.app/"products").exists())
        self.assertEqual(ub.plan(self.app)[0],self.old)

    def test_every_published_mixture_is_accepted(self):
        for names in (("policy.py","live_options.py","form.html"),tuple(ub.NEWER)):
            for k in names:
                (self.app/k).write_bytes(self.newer[k])
            old,_=ub.plan(self.app)
            ub.install(self.app,*ub.plan(self.app))
            ub.rollback(self.app,self.folder().name)
            self.assertEqual(ub.installed(self.app),old)
        (self.app/"live_options.py").write_bytes(b"edited")
        self.assertRaises(ValueError,ub.plan,self.app)

    def test_rollback_waits_for_new_requests(self):
        ub.install(self.app,*ub.plan(self.app))
        after=copy.deepcopy(self.catalog)
        after["targets"].append(dict(enabled=True,policy=dict(id="jp")))
        self.cfg.write_text(json.dumps(after))
        with contextlib.closing(sqlite3.connect(self.db)) as c, c:
            c.execute("INSERT INTO jobs VALUES ('r1','ops.a',?,'approval')",(json.dumps(dict(target="jp")),))
        self.assertRaisesRegex(ValueError,"r1",ub.rollback,self.app,self.folder().name,lambda _:self.fail("no prompt"))

    def test_request_during_confirmation(self):
        ub.install(self.app,*ub.plan(self.app))
        new=ub.installed(self.app)
        after=copy.deepcopy(self.catalog)
        after["targets"].append(dict(enabled=True,policy=dict(id="jp")))
        self.cfg.write_text(json.dumps(after))
        def ask(_):
            with contextlib.closing(sqlite3.connect(self.db)) as c, c:
                c.execute("INSERT INTO jobs VALUES ('r1','ops.a',?,'pending')",(json.dumps(dict(target="jp",user="ops.a")),))
            return "RESTORE"
        self.assertRaisesRegex(ValueError,"r1",ub.rollback,self.app,self.folder().name,ask)
        self.assertEqual([c.args[0] for c in self.services.call_args_list],["stop","start"])
        self.assertEqual((ub.installed(self.app),json.loads(self.cfg.read_text())),(new,after))

    def test_failed_config_restore_can_be_repeated(self):
        before=self.cfg.read_bytes()
        ub.install(self.app,*ub.plan(self.app))
        name=self.folder().name
        q=self.cfg.parent/"query.config"
        q.write_bytes(b"q2")
        self.cfg.write_text(json.dumps(dict(self.catalog,extra=1)))
        real=ub.up.put
        def broken(path,data):
            if path==q:
                raise OSError("disk full")
            real(path,data)
        with patch.object(ub.up,"put",broken):
            self.assertRaises(OSError,ub.rollback,self.app,name,lambda _:"RESTORE")
        self.assertNotEqual(self.cfg.read_bytes(),before)
        ub.rollback(self.app,name,lambda _:"RESTORE")
        self.assertEqual((self.cfg.read_bytes(),q.read_bytes()),(before,b"q1"))
        self.assertEqual((self.folder()/"after"/"query.config").read_bytes(),b"q2")

    def test_error_before_the_first_change_starts_services(self):
        ub.install(self.app,*ub.plan(self.app))
        new,name=ub.installed(self.app),self.folder().name
        self.cfg.write_text(json.dumps(dict(self.catalog,extra=1)))
        self.restart.reset_mock()
        real=ops.replace
        def full(path,data,mode=0o644):
            if path.name==target:
                raise OSError("disk full")
            real(path,data,mode)
        for target,calls in (("paused",[]),("state",["stop","start"])):
            self.services.reset_mock()
            with patch.object(ub.ops,"replace",full):
                self.assertRaises(OSError,ub.rollback,self.app,name,lambda _:"RESTORE")
            self.assertEqual([c.args[0] for c in self.services.call_args_list],calls)
        self.services.reset_mock()
        self.services.side_effect=[ub.subprocess.TimeoutExpired("systemctl",180),None]
        self.assertRaises(ub.subprocess.TimeoutExpired,ub.rollback,self.app,name,lambda _:"RESTORE")
        self.assertEqual([c.args[0] for c in self.services.call_args_list],["stop","start"])
        self.assertEqual((ub.installed(self.app),(self.folder()/"state").read_text()),(new,"done"))
        self.restart.assert_not_called()

    def test_paused_delivery_stays_paused(self):
        ub.install(self.app,*ub.plan(self.app))
        name=self.folder().name
        self.paused.return_value=True
        self.restart.side_effect=RuntimeError("down")
        with contextlib.redirect_stdout(io.StringIO()) as log:
            self.assertRaises(RuntimeError,ub.rollback,self.app,name)
        self.assertIn("--rollback "+name,log.getvalue())
        # The repeated run remembers the state from before the first one.
        self.restart.side_effect=None
        self.paused.side_effect=AssertionError("not asked again")
        ub.rollback(self.app,name)
        self.assertEqual(self.restart.call_args.args[1],ub.SERVICES[1:])

    def test_stopped_by_an_interrupted_run_is_started(self):
        ub.install(self.app,*ub.plan(self.app))
        name=self.folder().name
        self.restart.side_effect=RuntimeError("down")
        self.assertRaises(RuntimeError,ub.rollback,self.app,name)
        self.restart.side_effect=None
        self.paused.return_value=True
        ub.rollback(self.app,name)
        self.assertEqual(self.restart.call_args.args[1],ub.SERVICES)

    def test_unconfirmed_uploads_are_shown(self):
        sent=self.cfg.parent/"upload.sqlite"
        with contextlib.closing(sqlite3.connect(sent)) as c, c:
            c.execute("CREATE TABLE deliveries(id,hash,version)")
        with patch.object(ub,"STATES",[self.db,sent]):
            ub.install(self.app,*ub.plan(self.app))
            name=self.folder().name
            self.assertEqual(ub.unconfirmed(),set())
            with contextlib.closing(sqlite3.connect(sent)) as c, c:
                c.execute("CREATE TABLE attempts(id,hash)")
                c.execute("INSERT INTO attempts VALUES ('r9','h')")
            def more(_):
                with contextlib.closing(sqlite3.connect(sent)) as c, c:
                    c.execute("INSERT INTO attempts VALUES ('r10','h')")
                return "RESTORE"
            self.assertRaisesRegex(ValueError,"已取消",ub.rollback,self.app,name,lambda _:"")
            self.assertRaisesRegex(ValueError,"新的上传",ub.rollback,self.app,name,more)
            with contextlib.redirect_stdout(io.StringIO()) as log:
                ub.rollback(self.app,name,lambda _:"RESTORE")
            self.assertIn("r10 r9",log.getvalue())
        self.assertEqual(ub.installed(self.app),self.old)

    def test_service_commands(self):
        run=Mock()
        with patch.object(ub.subprocess,"run",run):
            for text,want in ((b"inactive\n",True),(b"active\n",False),(b"failed\n",False),(b"activating\n",False)):
                run.return_value.stdout=text
                self.assertEqual(self.real_paused(),want)
            run.reset_mock()
            with patch.object(ub.up,"verify"),patch.object(ub,"build_opener") as http:
                self.real_restart({"form.html":b""},ub.SERVICES[1:])
        http.assert_not_called()
        self.assertNotIn(ub.SERVICES[0],str(run.call_args_list))

    def test_regained_access(self):
        off,other,removed=(copy.deepcopy(self.catalog) for _ in range(3))
        removed["targets"][0]["policy"]["users"]=[]
        off["targets"][0]["enabled"]=False
        other["appsmith_session"]["users"]["a@x.org"]="ops.b"
        for now in (off,other,removed):
            self.assertEqual(ub.regained(self.catalog,now),["a@x.org ops.a hk"])
        self.assertEqual(ub.regained(self.catalog,self.catalog),[])

    def test_leftover_file_does_not_stop_recovery(self):
        ub.install(self.app,*ub.plan(self.app))
        (self.app/"products"/"tmpabc").write_bytes(b"x")
        ub.rollback(self.app,self.folder().name)
        self.assertEqual((self.folder()/"state").read_text(),"restored")

    def test_failed_write_leaves_no_file(self):
        with patch.object(ops.os,"fsync",side_effect=OSError("disk full")):
            self.assertRaises(OSError,ops.replace,self.app/"new.py",b"x")
        self.assertEqual({f.name for f in self.app.iterdir()},set(self.old))

    def test_damaged_backup_changes_nothing(self):
        ub.install(self.app,*ub.plan(self.app))
        new=ub.installed(self.app)
        f=self.folder()/"files"/"api.py"
        f.write_bytes(b"damaged")
        self.assertRaises(ValueError,ub.rollback,self.app,self.folder().name)
        f.unlink()
        self.assertRaises(ValueError,ub.rollback,self.app,self.folder().name)
        self.assertEqual(ub.installed(self.app),new)

    def test_interrupted_upgrade_can_be_restored(self):
        with patch.object(ub,"state",side_effect=lambda f,v:ub.ops.replace(f/"state",b"installing")):
            ub.install(self.app,*ub.plan(self.app))
        (self.app/"api.py").write_bytes(self.old["api.py"])
        (self.app/"resources.py").unlink()
        self.assertRaisesRegex(ValueError,"--rollback",ub.plan,self.app)
        ub.rollback(self.app,self.folder().name)
        self.assertEqual(ub.installed(self.app),self.old)

    def test_next_version(self):
        ub.install(self.app,*ub.plan(self.app))
        first=ub.installed(self.app)
        here=Path(self.app.parent/"next")
        for n,data in {**first,"products/rds.py":b"NAME='rds'\n","products/__init__.py":b"NAMES=()\n"}.items():
            (here/n).parent.mkdir(parents=True,exist_ok=True)
            (here/n).write_bytes(data)
        with patch.object(ub,"HERE",here),patch.object(ub,"ADDED",(*ub.ADDED,"products/rds.py")):
            ub.install(self.app,*ub.plan(self.app))
            self.assertTrue((self.app/"products/rds.py").is_file())
            ub.rollback(self.app,self.folder().name)
            self.assertEqual(ub.installed(self.app),first)
            # The version after a rollback is known, so the next upgrade can start from it.
            self.assertEqual(ub.plan(self.app)[0],first)

    def test_fresh_install_is_recorded(self):
        for n in (*ub.BASE,*ub.ADDED):
            (self.app/n).parent.mkdir(exist_ok=True)
            (self.app/n).write_bytes((ub.HERE/n).read_bytes())
        with patch.object(ub,"APP",self.app):
            ub.record()
        self.assertEqual((self.folder()/"state").read_text(),"done")

    def test_failed_start_restores(self):
        self.restart.side_effect=[RuntimeError("down"),None]
        self.assertRaises(RuntimeError,ub.install,self.app,*ub.plan(self.app))
        self.assertEqual(ub.installed(self.app),self.old)

    def test_local_edit_is_kept(self):
        (self.app/"api.py").write_bytes(b"fixed on the server")
        self.assertRaises(ValueError,ub.plan,self.app)


if __name__=="__main__":
    unittest.main(verbosity=2)
