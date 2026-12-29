"""Shared by Query API, uploader and the two trusted CodeBuild stages."""
import hashlib, json, re, time


class Denied(ValueError):
    pass


def require(ok, message="参数与当前策略不符"):
    if not ok:
        raise Denied(message)


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(obj):
    return hashlib.sha256(encode(obj)).hexdigest()


def unordered(value):
    """AWS may return the same lists in another order. Use only where the order has no meaning."""
    if isinstance(value, dict):
        return {k: unordered(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return sorted((unordered(v) for v in value), key=encode)
    return value


def matches(pattern, value):
    return isinstance(value, str) and bool(re.fullmatch(pattern, value))


def check_policy(p):
    require(set(p)-{"scope"} == set("id app environment site account region revision users images types keys networks max_disk".split()))
    # scope=account offers every eligible resource of the account instead of a fixed list.
    whole="scope" in p
    require(not whole or (p["scope"]=="account" and p["images"]==p["networks"]=={} and p["types"]==p["keys"]==[]),"账号范围策略不能同时包含固定名单")
    for k in ("id","app","environment","site"):
        require(matches(r"[a-z][a-z0-9-]{0,30}", p[k]), k)
    require(matches(r"\d{12}",p["account"]) and p["account"] != "000000000000")
    require(matches(r"[a-z]{2}-[a-z]+-\d",p["region"]))
    require(type(p["revision"]) is int and p["revision"]>0)
    require(type(p["max_disk"]) is int and 8<=p["max_disk"]<=1024)
    for field, regex in [("users",r"[a-zA-Z0-9._@-]{1,80}"),("keys",r"[a-zA-Z0-9_.-]{1,100}"),("types",r"[a-z0-9-]+\.[a-z0-9]+")]:
        if whole and field!="users":
            continue
        xs=p[field]
        require(isinstance(xs,list) and 0<len(xs)<=50 and all(matches(regex,x) for x in xs) and len(set(xs))==len(xs),field)
    if whole:
        return
    require("REPLACE_KEY" not in p["keys"],"请填写已批准的密钥对")
    for k,prefix in [("images","ami"),("networks","vpc")]:
        require(isinstance(p[k],dict) and 0<len(p[k])<=25)
        for key,v in p[k].items():
            require(matches(prefix+r"-(?:[0-9a-f]{8}|[0-9a-f]{17})",key) and int(key.split("-")[1],16)>0,key)
            require(isinstance(v.get("label"),str) and 1<=len(v["label"])<=80)
            if k=="images":
                require(set(v)=={"label","owner"} and matches(r"\d{12}",v["owner"]) and v["owner"]!="000000000000","请填写镜像所有者")
            else:
                require(set(v)=={"label","subnets","groups"})
                for kind,pre in (("subnets","subnet"),("groups","sg")):
                    require(type(v[kind]) is list and 0<len(v[kind])<=50)
                    require(all(matches(pre+r"-(?:[0-9a-f]{8}|[0-9a-f]{17})",x) and int(x.split("-")[1],16)>0 for x in v[kind]))


def label(x):
    return next((t["Value"] for t in x.get("Tags",[]) if t["Key"]=="Name"),"")


def inventory(ec2,p):
    """Resolve only reviewed IDs. Fail closed on stale AWS configuration."""
    check_policy(p)
    if "scope" in p:
        from live_options import account_options
        return finish(p,account_options(ec2,p))
    out={"images":[],"types":[],"networks":[],"keys":[]}
    for x in ec2.describe_images(ImageIds=list(p["images"]))["Images"]:
        key=x["ImageId"]
        if key not in p["images"] or x["OwnerId"]!=p["images"][key]["owner"]:
            continue
        if (x["State"]!="available" or x["RootDeviceType"]!="ebs" or x.get("ProductCodes")
            or x.get("Platform")=="windows" or x["VirtualizationType"]!="hvm"
            or x["Architecture"] not in ("x86_64","arm64") or len(x["BlockDeviceMappings"])!=1):
            continue
        root=x["BlockDeviceMappings"][0]
        if root["DeviceName"]!=x["RootDeviceName"] or not root.get("Ebs",{}).get("VolumeSize"):
            continue
        size=max(8,root["Ebs"]["VolumeSize"])
        if size<=p["max_disk"]:
            out["images"].append(dict(id=key,label=p["images"][key]["label"],arch=x["Architecture"],minimum=size))
    offerings={}
    pager=ec2.get_paginator("describe_instance_type_offerings")
    for page in pager.paginate(LocationType="availability-zone",Filters=[dict(Name="instance-type",Values=p["types"])]):
        for row in page["InstanceTypeOfferings"]:
            offerings.setdefault(row["InstanceType"],set()).add(row["Location"])
    for x in ec2.describe_instance_types(InstanceTypes=p["types"])["InstanceTypes"]:
        key=x["InstanceType"]
        if key in p["types"] and key in offerings and "ebs" in x["SupportedRootDeviceTypes"]:
            out["types"].append(dict(id=key,arch=sorted(x["ProcessorInfo"]["SupportedArchitectures"]),
                zones=sorted(offerings[key]),cpu=x["VCpuInfo"]["DefaultVCpus"],memory=x["MemoryInfo"]["SizeInMiB"]/1024))
    for x in ec2.describe_key_pairs(KeyNames=p["keys"])["KeyPairs"]:
        if x["KeyName"] in p["keys"]:
            out["keys"].append(dict(id=x["KeyName"],fingerprint=x["KeyFingerprint"]))
    for x in ec2.describe_vpcs(VpcIds=list(p["networks"]))["Vpcs"]:
        v=x["VpcId"]
        if v not in p["networks"] or x["OwnerId"]!=p["account"] or x["State"]!="available":
            continue
        n=p["networks"][v]
        subs=[]
        for s in ec2.describe_subnets(SubnetIds=n["subnets"])["Subnets"]:
            if (s["SubnetId"] in n["subnets"] and s["VpcId"]==v and s["OwnerId"]==p["account"]
                and s["State"]=="available" and s["AvailableIpAddressCount"]>0
                and not s["MapPublicIpOnLaunch"] and not s.get("AssignIpv6AddressOnCreation")
                and not s.get("Ipv6Native")):
                subs.append(dict(id=s["SubnetId"],label=label(s),zone=s["AvailabilityZone"],cidr=s["CidrBlock"]))
        groups=[]
        for g in ec2.describe_security_groups(GroupIds=n["groups"])["SecurityGroups"]:
            if g["GroupId"] not in n["groups"] or g["VpcId"]!=v or g["OwnerId"]!=p["account"]:
                continue
            # No unrestricted inbound rule on any protocol, including IPv6.
            if any(any(z["CidrIp"]=="0.0.0.0/0" for z in r.get("IpRanges",[])) or
                   any(z["CidrIpv6"]=="::/0" for z in r.get("Ipv6Ranges",[])) for r in g["IpPermissions"]):
                continue
            groups.append(dict(id=g["GroupId"],label=g["GroupName"],rules=digest(unordered(g["IpPermissions"]))))
        if groups and subs:
            out["networks"].append(dict(id=v,label=n["label"],subnets=sorted(subs,key=lambda i:i["id"]),
                groups=sorted(groups,key=lambda i:i["id"])))
    for values in out.values():
        values.sort(key=lambda i:i["id"])
    return finish(p,out)


def finish(p,out):
    for k in ("images","types","networks","keys"):
        require(out[k],"缺少符合策略的镜像、规格、密钥对或网络，请联系管理员")
    require(any(i["arch"] in t["arch"] and s["zone"] in t["zones"] for i in out["images"] for t in out["types"] for n in out["networks"] for s in n["subnets"]),"没有与镜像架构及子网可用区匹配的规格")
    out["max_disk"]=p["max_disk"]
    out["snapshot"]=digest([p,out])
    return out


def pick(rows,key):
    row=next((x for x in rows if x["id"]==key),None)
    require(row,"选项已失效或不在授权范围")
    return row


def validate(d,inv):
    require(type(d) is dict and set(d)==set("name image type key vpc subnet groups disk reason snapshot".split()),"申请字段不完整或包含额外参数")
    whole=inv.get("scope")=="account"
    changed="配置或 AWS 资源发生变化，请重新加载并确认"
    require(whole or d["snapshot"]==inv["snapshot"],changed)
    require(matches(r"[A-Za-z][A-Za-z0-9_-]{1,47}",d["name"]),"实例名称需为 2–48 位，以字母开头")
    require(matches(r"[^\x00-\x1f\x7f]{10,160}",d["reason"]) and len(d["reason"].strip())>=10,"用途需为 10–160 字的单行文本")
    image=pick(inv["images"],d["image"])
    spec=pick(inv["types"],d["type"])
    key=pick(inv["keys"],d["key"])
    net=pick(inv["networks"],d["vpc"])
    subnet=pick(net["subnets"],d["subnet"])
    require(image["arch"] in spec["arch"] and subnet["zone"] in spec["zones"],"镜像架构或可用区与实例类型不兼容")
    groups=d["groups"]
    require(type(groups) is list and 1<=len(groups)<=5 and all(type(x) is str for x in groups) and len(set(groups))==len(groups),"请选择 1–5 个不同的安全组")
    chosen=[pick(net["groups"],g) for g in groups]
    require(type(d["disk"]) is int and image["minimum"]<=d["disk"]<=inv["max_disk"],"系统盘容量不在允许范围")
    result=dict(os=image["label"],arch=image["arch"],zone=subnet["zone"],cpu=spec["cpu"],memory=spec["memory"])
    if whole:
        # Bind a request to its own resources. Unrelated account changes must not
        # invalidate it while it waits for approval.
        result["snapshot"]=digest([image,spec,key,net["id"],subnet,sorted(chosen,key=lambda g:g["id"])])
        require(d["snapshot"] in (inv["snapshot"],result["snapshot"]),changed)
    return result


def check_ticket(t,p,inv):
    require(set(t)==set("id action user created target policy params".split()))
    require(t["action"]=="ec2.create.v1" and matches("[0-9a-f]{32}",t["id"]))
    require(type(t["created"]) is int and 0<=time.time()-t["created"]<=604800,"申请超期")
    require(t["target"]==p["id"] and t["policy"]==digest(p) and t["user"] in p["users"],"目标已变更或申请人无权访问")
    return validate(t["params"],inv)
