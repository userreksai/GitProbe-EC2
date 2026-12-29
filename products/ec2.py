"""EC2 product. The rules live in policy.py because CodeBuild runs the same file."""
import policy

NAME="ec2"
LABEL="EC2"
FORM="form.html"
CREATE="ec2.create.v1"
ACTIONS={CREATE:"create"}

check_policy=policy.check_policy
check_ticket=policy.check_ticket


def inventory(client,p):
    """client(name) returns a read-only AWS client for the target account."""
    return policy.inventory(client("ec2"),p)


def validate(action,params,inv,current=None):
    """current is the saved configuration for a change, None for a create."""
    policy.require(action==CREATE and current is None)
    return policy.validate(params,inv)


def build(t):
    """CloudFormation template of one target. Used by administrators, not by the services."""
    import stack
    return stack.build(t)


def title(params):
    return params["name"]


def cloud_id(result):
    return result["instance"]
