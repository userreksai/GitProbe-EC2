"""Private loopback service running as the upload identity. No public route."""
import io, zipfile, hmac
from fastapi import FastAPI, Header, HTTPException
from common import db, secret, target, session, AWS_CONFIG, merged
from policy import require, digest, encode, Denied, matches

app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)


def package(data):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as z:
        z.writestr("request.json",encode(data))
    return buf.getvalue()


def deliver(data):
    require(set(data)=={"ticket","pr","sha"})
    r=data["ticket"]
    t=target(r["target"],r["user"])
    p=t["policy"]
    require(r["policy"]==digest(p) and matches("[0-9a-f]{32}",r["id"]) and len(encode(data))<=8192)
    merged(data["pr"],data["sha"],r)
    with db() as con:
        con.execute("CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY, hash TEXT, version TEXT)")
        con.execute("BEGIN IMMEDIATE")
        old=con.execute("SELECT * FROM deliveries WHERE id=?",(r["id"],)).fetchone()
        if old:
            require(old["hash"]==digest(data))
            return old["version"]
        s=session(t,"upload").client("s3",config=AWS_CONFIG)
        result=s.put_object(Bucket=t["inbox"],Key="ec2/source.zip",Body=package(data),
            ServerSideEncryption="AES256",ExpectedBucketOwner=p["account"],ContentType="application/zip")
        version=result["VersionId"]
        require(version and version!="null","未启用版本控制")
        con.execute("INSERT INTO deliveries VALUES (?,?,?)",(r["id"],digest(data),version))
    return version


@app.post("/deliver")
def submit(data:dict,x_internal:str=Header()):
    if not hmac.compare_digest(x_internal.encode(),secret("internal.key").encode()):
        raise HTTPException(403)
    try:
        return {"version":deliver(data)}
    except Denied:
        raise HTTPException(409)
