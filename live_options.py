"""Discover read-only EC2 form choices. These data never authorize a launch."""
from policy import digest, label, unordered

CANONICAL = "099720109477"
AMIS = [
    (CANONICAL, "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-", "Ubuntu 24.04 LTS"),
    (CANONICAL, "ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-", "Ubuntu 22.04 LTS"),
    ("amazon", "al2023-ami-2023.", "Amazon Linux 2023"),
]


def rows(ec2, action, key, **kwargs):
    if ec2.can_paginate(action) is True:
        pages = ec2.get_paginator(action).paginate(**kwargs)
    else:
        pages = [getattr(ec2, action)(**kwargs)]
    for page in pages:
        yield from page[key]


def images(ec2, account, single=False):
    # Avoid an unfiltered public-AMI search. Keep the latest releases per architecture.
    choices = {}
    names = [prefix+"*" for _,prefix,_ in AMIS]
    criteria = [{"Name":"state","Values":["available"]},{"Name":"name","Values":names}]
    groups = [
        rows(ec2,"describe_images","Images",Owners=[CANONICAL,"amazon"],Filters=criteria),
        rows(ec2,"describe_images","Images",Owners=["self"],Filters=[{"Name":"state","Values":["available"]}]),
    ]
    series = {}
    for idx, group in enumerate(groups):
        for item in group:
            arch = item.get("Architecture")
            if (item.get("State")!="available" or item.get("RootDeviceType")!="ebs" or
                item.get("Platform")=="windows" or item.get("ProductCodes") or
                item.get("VirtualizationType")!="hvm" or arch not in ("x86_64","arm64")):
                continue
            name = item.get("Name","")
            if idx==0:
                title = next((title for owner,prefix,title in AMIS if name.startswith(prefix)
                              and owner in (item["OwnerId"],item.get("ImageOwnerAlias"))),None)
                if not title:
                    continue
            else:
                if item["OwnerId"]!=account or item.get("Public"):
                    continue
                title = name or item["ImageId"]
            if single and len(item.get("BlockDeviceMappings",[]))!=1:
                continue
            disks = [b for b in item.get("BlockDeviceMappings",[]) if b.get("Ebs")]
            if len(disks)!=1 or disks[0].get("DeviceName")!=item.get("RootDeviceName"):
                continue
            size = disks[0]["Ebs"].get("VolumeSize")
            if not size or size>100:
                continue
            created = item.get("CreationDate","")[:10]
            entry = dict(id=item["ImageId"],label=title+" · "+created,arch=arch,minimum=max(size,8))
            rank = next((i for i,(_,_,n) in enumerate(AMIS) if title==n),len(AMIS))
            series.setdefault((rank,arch!="x86_64",title),[]).append((created,entry))
    for group in sorted(series):
        for _,item in sorted(series[group],key=lambda x:x[0],reverse=True)[:5]:
            choices[item["id"]]=item
    return list(choices.values())


def machine_types(ec2):
    zones = {}
    for row in rows(ec2,"describe_instance_type_offerings","InstanceTypeOfferings",LocationType="availability-zone"):
        zones.setdefault(row["InstanceType"],set()).add(row["Location"])
    result=[]
    for spec in rows(ec2,"describe_instance_types","InstanceTypes"):
        kind=spec["InstanceType"]
        arch=sorted(set(spec["ProcessorInfo"]["SupportedArchitectures"]) & {"x86_64","arm64"})
        if not arch or kind not in zones or "ebs" not in spec["SupportedRootDeviceTypes"]:
            continue
        if "hvm" not in spec.get("SupportedVirtualizationTypes",["hvm"]):
            continue
        result.append(dict(id=kind,arch=arch,zones=sorted(zones[kind]),
            cpu=spec["VCpuInfo"]["DefaultVCpus"],memory=spec["MemoryInfo"]["SizeInMiB"]/1024))
    first=["t3.micro","t3.small","t4g.micro","t4g.small"]
    return sorted(result,key=lambda v:(first.index(v["id"]) if v["id"] in first else len(first),v["id"]))


def networks(ec2,account,first=None):
    result={}
    for v in rows(ec2,"describe_vpcs","Vpcs"):
        if v.get("OwnerId")==account and v.get("State")=="available":
            result[v["VpcId"]]=dict(id=v["VpcId"],label=label(v) or ("Default VPC" if v.get("IsDefault") else v["VpcId"]),
                cidr=v.get("CidrBlock",""),subnets=[],groups=[])
    for s in rows(ec2,"describe_subnets","Subnets"):
        v=result.get(s["VpcId"])
        if v is None or s.get("OwnerId")!=account:
            continue
        why=""
        if s["State"]!="available" or s["AvailableIpAddressCount"]==0:
            why="不可用或没有剩余 IP"
        elif s.get("MapPublicIpOnLaunch") or s.get("AssignIpv6AddressOnCreation") or s.get("Ipv6Native"):
            why="自动分配公网 IPv4 或 IPv6"
        v["subnets"].append(dict(id=s["SubnetId"],label=label(s),zone=s["AvailabilityZone"],
                                cidr=s.get("CidrBlock",""),blocked=why))
    for g in rows(ec2,"describe_security_groups","SecurityGroups"):
        v=result.get(g.get("VpcId"))
        if v is None or g.get("OwnerId")!=account:
            continue
        public=any(any(x.get("CidrIp")=="0.0.0.0/0" for x in r.get("IpRanges",[])) or
                   any(x.get("CidrIpv6")=="::/0" for x in r.get("Ipv6Ranges",[]))
                   for r in g.get("IpPermissions",[]))
        v["groups"].append(dict(id=g["GroupId"],label=g["GroupName"],blocked="存在全网入站规则" if public else "",
                                rules=digest(unordered(g.get("IpPermissions",[])))))
    for n in result.values():
        for k in ("subnets","groups"):
            n[k].sort(key=lambda item:(bool(item["blocked"]),item["id"]))
    return sorted(result.values(),key=lambda item:(item["id"]!=first,item["label"],item["id"]))


def read_options(ec2,account,region,pilot):
    keys=sorted((dict(id=k["KeyName"],type=k.get("KeyType",""),fingerprint=k.get("KeyFingerprint",""))
                 for k in rows(ec2,"describe_key_pairs","KeyPairs")),key=lambda k:k["id"])
    opts=dict(networks=networks(ec2,account,pilot),keys=keys,images=images(ec2,account),
              types=machine_types(ec2),max_disk=100)
    opts["snapshot"]=digest(opts)
    return {"target":dict(id="hk-test",app="EC2",environment="只读",site="hk",account=account,region=region),
            "options":opts,"scope":"account-readonly"}


def account_options(ec2,p):
    """All eligible resources for a scope=account policy, checked again by both CodeBuild stages."""
    nets,skipped=[],[]
    for n in networks(ec2,p["account"]):
        subs=[{k:s[k] for k in ("id","label","zone","cidr")} for s in n["subnets"] if not s["blocked"]]
        groups=[{k:g[k] for k in ("id","label","rules")} for g in n["groups"] if not g["blocked"]]
        if subs and groups:
            nets.append(dict(id=n["id"],label=n["label"],subnets=subs,groups=groups))
        else:
            skipped.append(dict(id=n["id"],label=n["label"],why="无合规子网" if not subs else "无合规安全组"))
    keys=sorted((dict(id=k["KeyName"],fingerprint=k.get("KeyFingerprint",""))
                 for k in rows(ec2,"describe_key_pairs","KeyPairs")),key=lambda k:k["id"])
    return dict(images=[i for i in images(ec2,p["account"],True) if i["minimum"]<=p["max_disk"]],
                types=machine_types(ec2),networks=nets,keys=keys,skipped=skipped,scope="account")
