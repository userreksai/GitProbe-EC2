"""Render the public templates only in the host's private staging directory."""
import ast
import configparser
import ipaddress
import json
import re
import shlex
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
PRIVATE = Path("/var/lib/gitprobe-hk06")
API = Path("/opt/gitprobe-api/api.py")
CONFIG = Path("/etc/gitprobe-query/config")


def read_baseline(api, config):
    values = {}
    for item in ast.parse(api.read_text(encoding="utf8")).body:
        if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
            key = item.targets[0].id
            if key in {"account", "name", "region", "role", "cidr"}:
                if key in values:
                    raise ValueError("duplicate constant in 05")
                values[key] = ast.literal_eval(item.value)
    for key, pattern in {"account":r"[0-9]{12}", "name":r"[A-Za-z0-9_.-]{1,80}",
                         "region":"ap-east-1", "role":r"[a-zA-Z0-9+=,.@_-]{1,64}"}.items():
        if not re.fullmatch(pattern,values.get(key,"")):
            raise ValueError("05 constant " + key)
    values["cidr"] = str(ipaddress.IPv4Network(values["cidr"],strict=True))
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(config,encoding="utf8")
    args = shlex.split(cp.get("profile query","credential_process"))
    arn = "arn:aws:iam::"+values["account"]+":role/"+values["role"]
    if args.count("--role-arn") != 1 or args[args.index("--role-arn")+1] != arn:
        raise ValueError("04 profile and 05 role differ")
    return values


def render(v, dest):
    swaps = {"111122223333":v["account"], "example-query-role":v["role"],
             "example-pilot-vpc":v["name"],"192.0.2.0/24":v["cidr"]}
    for name in ["hk06.py","hk06.sh","policy.py","live_options.py","catalog.example.json","06-query-extra.example.json"]:
        text = (SOURCE/name).read_text(encoding="utf8")
        if name != "policy.py":
            text = re.sub("|".join(re.escape(s) for s in swaps),lambda m:swaps[m[0]],text)
        if name=="06-query-extra.example.json":
            name = "06-query-extra.json"
        path = dest/name
        if path.is_symlink():
            raise ValueError("unexpected symlink")
        path.write_bytes(text.encode("utf8"))
        path.chmod(0o600)
    # Preserve the six-action delta. Offer a separate complete role policy
    # for hosts where the original 05 grant is missing.
    policy = json.loads((dest/"06-query-extra.json").read_bytes())
    grant = policy["Statement"][0]
    grant["Sid"] = "GitProbeHKReadVpcAndLaunchOptions"
    grant["Action"].insert(0,"ec2:DescribeVpcs")
    combined = dest/"05-06-query-read.json"
    if combined.is_symlink():
        raise ValueError("unexpected symlink")
    combined.write_text(json.dumps(policy,indent=2)+"\n",encoding="utf8")
    combined.chmod(0o600)
    local = dest/"hk-catalog.json"
    if local.exists():
        p = json.loads(local.read_text(encoding="utf8"))["targets"][0]["policy"]
        if p["account"] != v["account"] or p["region"] != v["region"]:
            raise ValueError("saved target differs from 05")


if __name__=="__main__":
    try:
        baseline = read_baseline(API,CONFIG)
        render(baseline,PRIVATE)
        print("04 / 05 角色一致。请在本机核对目标",baseline["account"],baseline["region"],baseline["role"])
    except Exception as exc:
        raise SystemExit("STOP 无法匹配 04 查询 profile 与 05 配置，请核对原部署。错误类型 "+type(exc).__name__) from None
