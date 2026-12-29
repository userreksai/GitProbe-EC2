"""Private loopback service running as the upload identity. No public route."""
import hashlib, io, zipfile, hmac, threading
from botocore.config import Config
from botocore.exceptions import ClientError
from fastapi import FastAPI, Header, HTTPException
import products
from common import db, secret, target, session, AWS_CONFIG, merged
from policy import require, digest, encode, Denied, matches

# A lost reply must not be retried inside boto3: that would store a second version unnoticed.
PUT_CONFIG=AWS_CONFIG.merge(Config(retries={"max_attempts":0}))
busy=threading.Lock()
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)


def package(data):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as z:
        # Fixed timestamp: the same request always gives the same bytes.
        z.writestr(zipfile.ZipInfo("request.json"),encode(data))
    return buf.getvalue()


def stored(s3,bucket,key,body,account):
    """Version of an upload that reached S3 before this service could record it."""
    tag='"'+hashlib.md5(body,usedforsecurity=False).hexdigest()+'"'
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket,Prefix=key,ExpectedBucketOwner=account):
            for v in page.get("Versions",[]):
                if v["Key"]==key and v["ETag"]==tag:
                    return v["VersionId"]
    except ClientError as e:
        # Stacks from before this permission. Upload again, the single-use receipt stops a second apply.
        if e.response["Error"]["Code"]!="AccessDenied":
            raise


def deliver(data):
    require(set(data)=={"ticket","pr","sha"})
    r=data["ticket"]
    t=target(r["target"],r["user"])
    p=t["policy"]
    product=products.product(t)
    require(products.of(r["action"]) is product,"操作与目标产品不符")
    require(r["policy"]==digest(p) and matches("[0-9a-f]{32}",r["id"]) and len(encode(data))<=8192)
    merged(data["pr"],data["sha"],r)
    with busy:
        return send(t,p,product,data)


def send(t,p,product,data):
    rid=data["ticket"]["id"]
    s=session(t,"upload").client("s3",config=PUT_CONFIG)
    with db() as con:
        con.execute("CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY, hash TEXT, version TEXT)")
        # Apart from deliveries, because an older version of this service would take a row without a version as delivered.
        con.execute("CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY, hash TEXT)")
        old=con.execute("SELECT * FROM deliveries WHERE id=?",(rid,)).fetchone()
        if old:
            require(old["hash"]==digest(data))
            return old["version"]
        tried=con.execute("SELECT * FROM attempts WHERE id=?",(rid,)).fetchone()
        if tried:
            require(tried["hash"]==digest(data))
        else:
            # Saved before the upload. Without a delivery its outcome is unknown.
            con.execute("INSERT INTO attempts VALUES (?,?)",(rid,digest(data)))
    key=product.NAME+"/source.zip"
    body=package(data)
    version=stored(s,t["inbox"],key,body,p["account"]) if tried else None
    if not version:
        version=s.put_object(Bucket=t["inbox"],Key=key,Body=body,
            ServerSideEncryption="AES256",ExpectedBucketOwner=p["account"],ContentType="application/zip")["VersionId"]
    require(version and version!="null","未启用版本控制")
    with db() as con:
        con.execute("INSERT INTO deliveries VALUES (?,?,?)",(rid,digest(data),version))
        con.execute("DELETE FROM attempts WHERE id=?",(rid,))
    return version


@app.post("/deliver")
def submit(data:dict,x_internal:str=Header()):
    if not hmac.compare_digest(x_internal.encode(),secret("internal.key").encode()):
        raise HTTPException(403)
    try:
        return {"version":deliver(data)}
    except Denied:
        raise HTTPException(409)
