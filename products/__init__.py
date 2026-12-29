"""Product registry. Both services stay generic, each AWS product is one module here.

To add a product, create products/<name>.py with the same names as products/ec2.py and
list it in NAMES. A deployment target selects its product with "product" in catalog.json.
"""
import importlib
from policy import require

NAMES=("ec2",)
# What both services use. build is only for administrators.
NEEDS=("NAME","LABEL","FORM","CREATE","ACTIONS","check_policy","check_ticket","inventory","validate","title","cloud_id")


def get(name):
    require(name in NAMES,"未支持的产品")
    p=importlib.import_module("products."+name)
    missing=[k for k in NEEDS if not hasattr(p,k)]
    require(not missing,"产品模块 "+name+" 缺少 "+" ".join(missing))
    return p


def product(t):
    # Targets written before the split have no product field.
    return get(t.get("product","ec2"))


def of(action):
    require(isinstance(action,str),"未支持的操作")
    p=get(action.split(".")[0])
    require(action in p.ACTIONS,"未支持的操作")
    return p


def kind(action):
    """create makes a new resource, change needs an existing one and its lock."""
    k=of(action).ACTIONS[action]
    require(k in ("create","change"))
    return k
