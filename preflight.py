"""Read-only check under a local bootstrap profile or the installed query user."""
import argparse, json
from pathlib import Path
import boto3
from common import AWS_CONFIG, target, session
import products
from policy import require


def main():
    p=argparse.ArgumentParser()
    p.add_argument("target")
    p.add_argument("--catalog",type=Path)
    p.add_argument("--profile")
    a=p.parse_args()
    if a.catalog:
        cat=json.loads(a.catalog.read_text(encoding="utf-8-sig"))
        matches=[x for x in cat["targets"] if x["policy"]["id"]==a.target]
        require(len(matches)==1 and a.profile,"请指定本账号只读 profile")
        t=matches[0]
        s=boto3.Session(profile_name=a.profile,region_name=t["policy"]["region"])
    else:
        t=target(a.target)
        s=session(t,"query")
    policy=t["policy"]
    product=products.product(t)
    product.check_policy(policy)
    ident=s.client("sts",config=AWS_CONFIG).get_caller_identity()
    require(ident["Account"]==policy["account"],"当前 AWS 账号错误，停止")
    inv=product.inventory(lambda name:s.client(name,config=AWS_CONFIG),policy)
    if product.NAME!="ec2":
        print(policy["id"],policy["region"],"已核对账号和可选资源")
        return
    print(policy["id"],policy["region"],"已核对账号、镜像所有者、密钥对及网络")
    for n in inv["networks"]:
        print(n["id"],"通过过滤的安全组",",".join(g["id"] for g in n["groups"]))
        for sub in n["subnets"]:
            for i in inv["images"]:
                types=[spec["id"] for spec in inv["types"] if sub["zone"] in spec["zones"] and i["arch"] in spec["arch"]]
                print(" ",sub["id"],sub["zone"],i["id"],i["arch"],str(i["minimum"])+" GiB 起",",".join(types) or "无合适规格")
    print("仅检查可选组合。请另行检查子网路由、管理通道、配额与费用。")


if __name__=="__main__":
    main()
