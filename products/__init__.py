"""Product registry. Both services stay generic, each AWS product is one module here.

To add a product, create products/<name>.py with the same names as products/ec2.py and
list it in NAMES. A deployment target selects its product with "product" in catalog.json.
"""
import importlib
from policy import require

NAMES=("ec2",)


def get(name):
    require(name in NAMES,"未支持的产品")
    return importlib.import_module("products."+name)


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
