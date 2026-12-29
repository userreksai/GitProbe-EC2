"""Trusted code from the stack, never from the request repo."""
import hashlib, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
import boto3
from policy import check_ticket, inventory, require, encode, digest, matches

HERE=Path(__file__).resolve().parent
FILES=["request.json","saved.tfplan","provider.lock","review.json"]


def verify_plan(plan,r):
    changes=plan["resource_changes"]
    require(len(changes)==1 and changes[0]["address"]=="aws_instance.requested"
            and changes[0]["change"]["actions"]==["create"],"Only one create is permitted")
    a=changes[0]["change"]["after"]
    d=r["params"]
    require(a["ami"]==d["image"] and a["instance_type"]==d["type"] and a["subnet_id"]==d["subnet"]
            and a["key_name"]==d["key"] and sorted(a["vpc_security_group_ids"])==sorted(d["groups"])
            and a["associate_public_ip_address"] is False and a["metadata_options"][0]["http_tokens"]=="required"
            and a["tags"]["RequestId"]==r["id"] and a["tags"]["Name"]==d["name"])
    disk=a["root_block_device"]
    require(len(disk)==1 and disk[0]["encrypted"] is True and disk[0]["volume_type"]=="gp3"
            and disk[0]["volume_size"]==d["disk"])


def proof(dir):
    return digest({k:hashlib.sha256((dir/k).read_bytes()).hexdigest() for k in FILES})


def run(mode):
    src=Path(os.environ["CODEBUILD_SRC_DIR"])
    execution=os.environ["RUN_ID"]
    plan=mode=="Plan"
    require(plan or mode=="Apply")
    require(set(i.name for i in src.iterdir())==({"request.json"} if plan else set(FILES)))
    require(all(i.is_file() and not i.is_symlink() for i in src.iterdir()))
    require((src/"request.json").stat().st_size<8193)
    if not plan:
        require(os.environ["ENABLE_APPLY"]=="true","Apply disabled")
        require(proof(src)==os.environ["APPROVED_HASH"],"Artifact mismatch")
    data=json.loads((src/"request.json").read_bytes())
    require(set(data)=={"ticket","pr","sha"} and type(data["pr"]) is int and data["pr"]>0
            and matches("[0-9a-f]{40}(?:[0-9a-f]{24})?",data["sha"]))
    p=json.loads((HERE/"policy.json").read_bytes())
    r=data["ticket"]
    require(boto3.client("sts").get_caller_identity()["Account"]==p["account"] and os.environ["AWS_REGION"]==p["region"])
    check_ticket(r,p,inventory(boto3.client("ec2"),p))
    d=r["params"]
    rid=r["id"]
    statekey="ec2/"+rid+"/terraform.tfstate"
    trusted=digest({n:hashlib.sha256((HERE/n).read_bytes()).hexdigest() for n in ("runner.py","policy.py","live_options.py","policy.json","main.tf")})
    if not plan:
        meta=json.loads((src/"review.json").read_bytes())
        require(meta["execution"]==execution and meta["module"]==trusted and 0<=time.time()-meta["time"]<=86400)
    work=Path(tempfile.mkdtemp())
    os.chdir(work)
    shutil.copyfile(HERE/"main.tf",work/"main.tf")
    v={k:d[k] for k in ("name","image","type","key","subnet","groups","disk")}
    v.update(account=p["account"],region=p["region"],id=rid,target=p["id"])
    (work/"ticket.auto.tfvars.json").write_bytes(encode({"ticket":v}))

    def tf(*args,read=False):
        cmd=["/tmp/terraform",*args]
        if read:
            return json.loads(subprocess.check_output(cmd))
        subprocess.run(cmd,check=True)

    if not plan:
        shutil.copyfile(src/"provider.lock",work/".terraform.lock.hcl")
        shutil.copyfile(src/"saved.tfplan",work/"saved.tfplan")
    tf("init","-input=false","-no-color","-backend-config=bucket="+os.environ["STATE_BUCKET"],
        "-backend-config=key="+statekey,"-backend-config=region="+p["region"],*([] if plan else ["-lockfile=readonly"]))
    if plan:
        tf("plan","-input=false","-no-color","-lock-timeout=60s","-out=saved.tfplan")
    verify_plan(tf("show","-json","saved.tfplan",read=True),r)
    if plan:
        out=src/"out"
        out.mkdir()
        shutil.copyfile(src/"request.json",out/"request.json")
        shutil.copyfile(work/"saved.tfplan",out/"saved.tfplan")
        shutil.copyfile(work/".terraform.lock.hcl",out/"provider.lock")
        (out/"review.json").write_bytes(encode(dict(time=int(time.time()),module=trusted,execution=execution)))
        (src/"digest.txt").write_text(proof(out))
        (src/"summary.txt").write_text(" ".join([rid,r["user"],p["id"],p["account"],p["region"],
            d["name"],d["type"],d["image"],d["subnet"],str(d["disk"])+"GiB",data["sha"]]))
        print("Review request",rid,"PR",data["pr"],"SHA",data["sha"],"Artifact SHA256",proof(out))
    else:
        s3=boto3.client("s3")
        # A single-use receipt also blocks replays after a partial apply.
        s3.put_object(Bucket=os.environ["STATE_BUCKET"],Key="receipts/"+rid,Body=encode(meta),
            IfNoneMatch="*",ExpectedBucketOwner=p["account"])
        tf("apply","-no-color","-input=false","-lock-timeout=60s","saved.tfplan")
        out=tf("output","-json",read=True)
        result=dict(request=rid,sha=data["sha"],execution=execution,module=trusted,
                    instance=out["instance_id"]["value"],private_ip=out["private_ip"]["value"])
        s3.put_object(Bucket=os.environ["INBOX"],Key="results/"+rid+".json",Body=encode(result),
            ExpectedBucketOwner=p["account"],IfNoneMatch="*",ContentType="application/json")


if __name__=="__main__":
    run(sys.argv[1])
