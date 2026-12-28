"""Offline tests for account-wide options, from the form's data to the stack and installer."""
import contextlib
import copy
import io
import json
from pathlib import Path
import sqlite3
import sys
import unittest
from unittest.mock import Mock, patch

import enable_account_options as ea
import hk06
import policy
import runner
import stack
import test_flow
from test_flow import G, I, S, V

OWNER = "111122223333"


def account_aws():
    e = test_flow.aws()
    e.can_paginate.side_effect = lambda op: op == "describe_instance_type_offerings"
    image = e.describe_images.return_value["Images"][0]
    image.update(OwnerId=ea.stack.CANONICAL, CreationDate="2026-12-18",
                 Name="ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-1")
    extra = copy.deepcopy(image)
    extra.update(ImageId="ami-000000000000000aa")
    extra["BlockDeviceMappings"].append({"VirtualName": "ephemeral0"})
    e.describe_images.return_value["Images"].append(extra)
    e.describe_vpcs.return_value["Vpcs"].append(dict(VpcId="vpc-00000012", State="available", OwnerId=OWNER))
    spec = copy.deepcopy(e.describe_instance_types.return_value["InstanceTypes"][0])
    spec.update(InstanceType="m7i.large")
    e.describe_instance_types.return_value["InstanceTypes"].append(spec)
    e.get_paginator.return_value.paginate.return_value[0]["InstanceTypeOfferings"].append(
        dict(InstanceType="m7i.large", Location="ap-east-1a"))
    return e


class Account(unittest.TestCase):
    def setUp(self):
        self.cfg = test_flow.fixture()
        self.t = self.cfg["targets"][0]
        self.t.update(pipeline="test-pipeline", inbox="test-bucket")
        self.listed = self.t["policy"]
        self.p = dict(self.listed, scope="account", images={}, networks={}, types=[], keys=[])
        self.ec2 = account_aws()
        self.inv = policy.inventory(self.ec2, self.p)
        self.d = dict(name="app-01", image=I, type="m7i.large", key="ops-key", vpc=V, subnet=S, groups=[G],
                      disk=20, reason="应用功能测试预计使用三天", snapshot=self.inv["snapshot"])

    def test_everything_eligible_is_offered(self):
        self.assertEqual([t["id"] for t in self.inv["types"]], ["t3.micro", "m7i.large"])
        self.assertEqual([i["id"] for i in self.inv["images"]], [I])
        self.assertEqual([n["id"] for n in self.inv["networks"]], [V])
        self.assertEqual(self.inv["skipped"][0]["id"], "vpc-00000012")
        self.ec2.describe_key_pairs.assert_called_with()

    def test_policy_shape(self):
        for bad in (dict(scope="all"), dict(types=["t3.micro"]), dict(users=[])):
            self.assertRaises(policy.Denied, policy.check_policy, {**self.p, **bad})
        self.assertRaises(policy.Denied, policy.check_policy, {**self.listed, "images": {}})

    def test_ticket_ignores_unrelated_changes_only(self):
        self.d["snapshot"] = policy.validate(self.d, self.inv)["snapshot"]
        self.ec2.describe_key_pairs.return_value["KeyPairs"].append(dict(KeyName="new", KeyFingerprint="x"))
        inv = policy.inventory(self.ec2, self.p)
        self.assertNotEqual(inv["snapshot"], self.inv["snapshot"])
        policy.validate(self.d, inv)
        group = self.ec2.describe_security_groups.return_value["SecurityGroups"][0]
        group["IpPermissions"] = [dict(IpRanges=[dict(CidrIp="10.0.0.0/8")])]
        self.assertRaises(policy.Denied, policy.validate, self.d, policy.inventory(self.ec2, self.p))
        group["IpPermissions"] = [dict(IpRanges=[dict(CidrIp="0.0.0.0/0")])]
        self.assertRaises(policy.Denied, policy.inventory, self.ec2, self.p)

    def test_stack(self):
        t = dict(self.t, policy=self.p)
        built = stack.build(t)
        self.assertLess(len(policy.encode(built)), 51200)
        rules = built["Resources"]["ApplyRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        launch = [r["Fn::If"][1] for r in rules if "Fn::If" in r]
        image = [r for r in launch if "::image/*" in json.dumps(r["Resource"])]
        self.assertEqual(image[0]["Condition"]["StringEquals"]["ec2:Owner"], ["amazon", stack.CANONICAL, OWNER])
        for r in launch:
            self.assertNotIn("ec2:InstanceType", json.dumps(r))
        self.assertTrue(all("RunInstances" not in json.dumps(r) for r in rules if "Fn::If" not in r))
        self.assertIn("ec2:InstanceType", json.dumps(stack.build(self.t)))


class Api(test_flow.Flow):
    def test_account_request(self):
        self.p.update(scope="account", images={}, networks={}, types=[], keys=[])
        (test_flow.common.ROOT/"catalog.json").write_bytes(policy.encode(self.cfg))
        self.aws.client.return_value = ec2 = account_aws()
        born = self.client.get("/api/v2/options/hk-test").json()
        body = copy.deepcopy(self.body)
        body["params"].update(snapshot=born["snapshot"], type="m7i.large")
        checked = self.client.post("/api/v2/preview", json=body)
        self.assertEqual(checked.status_code, 200)
        body["params"]["snapshot"] = checked.json()["snapshot"]
        ec2.describe_key_pairs.return_value["KeyPairs"].append(dict(KeyName="new", KeyFingerprint="x"))
        self.assertEqual(self.client.post("/api/v2/requests", json=body).status_code, 200)
        self.assertEqual(self.client.post("/api/v2/requests", json=body).status_code, 200)
        ticket = json.loads(test_flow.api.owned_history("ops.hk", "ops.hk") and self.ticket())
        policy.check_ticket(ticket, self.p, policy.inventory(ec2, self.p))

    def ticket(self):
        with test_flow.common.db() as c:
            return c.execute("SELECT ticket FROM jobs").fetchone()["ticket"]


for name in [n for n in dir(test_flow.Flow) if n.startswith("test_")]:
    setattr(Api, name, None)
del name


class Install(unittest.TestCase):
    def setUp(self):
        import tempfile
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.cfg = test_flow.fixture()
        self.cfg["targets"][0].update(pipeline="test-pipeline", inbox="test-bucket")
        self.log = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(patch.multiple(ea.up, BACKUPS=root/"b", CFG=root/"catalog.json", APP=root))
        self.enterContext(patch.multiple(ea, STAGE=root/"b"/"account-plan", DATABASE=root/"jobs.sqlite"))
        self.verify = self.enterContext(patch.object(ea.up, "verify"))
        self.enterContext(patch.object(hk06, "connect", return_value=account_aws()))
        self.enterContext(patch.object(ea.os, "geteuid", return_value=0, create=True))
        self.enterContext(patch.object(ea.os, "umask"))
        self.run = self.enterContext(patch.object(ea.subprocess, "run", side_effect=self.worker))
        (root/"catalog.json").write_text(json.dumps(self.cfg), encoding="utf8")
        for k in ea.KNOWN:
            (root/k).write_bytes(b"old "+k.encode())
        self.enterContext(patch.dict(ea.KNOWN, {k: ea.up.hashes({k: b"old "+k.encode()})[k] for k in ea.KNOWN}))
        con = sqlite3.connect(ea.DATABASE)
        con.execute("CREATE TABLE jobs(id TEXT, stage TEXT)")
        con.commit()
        con.close()
        self.root, self.before = root, ea.current()

    def worker(self, cmd, **kwargs):
        if cmd[0] == "systemctl":
            return None
        self.assertEqual(kwargs["user"], "gitquery")
        out = io.StringIO()
        with patch.dict(sys.modules), patch.object(sys, "path", sys.path.copy()), \
                patch.object(sys, "stdin", io.StringIO(kwargs["input"])), contextlib.redirect_stdout(out):
            exec(cmd[-1], {})
        return Mock(returncode=0, stdout=out.getvalue())

    def call(self, mode, *answers):
        with patch("sys.argv", ["x", mode]), patch("builtins.input", side_effect=answers):
            ea.main()

    def hash(self):
        return json.loads((ea.STAGE/"stack.json").read_bytes())["Outputs"]["PolicyHash"]["Value"]

    def test_upgrade_and_rollback(self):
        self.call("--prepare")
        self.assertIn("1 个 VPC / 1 个密钥对 / 1 个镜像 / 2 个规格", self.log.getvalue())
        self.assertEqual(ea.current(), self.before)
        self.assertRaises(policy.Denied, self.call, "--install", "wrong")
        self.assertEqual(ea.current(), self.before)
        self.call("--install", self.hash())
        now = ea.current()
        self.assertEqual(now["policy.py"], (ea.up.HERE/"policy.py").read_bytes())
        self.assertEqual(json.loads(now["catalog.json"])["targets"][0]["policy"]["scope"], "account")
        self.assertIn("gitprobe-ec2-upload.service", str(self.run.call_args_list))
        self.assertRaises(policy.Denied, self.call, "--prepare")
        self.call("--rollback")
        self.assertEqual(ea.current(), self.before)

    def test_failed_install_restores(self):
        self.call("--prepare")
        self.verify.side_effect = [RuntimeError("bad"), None]
        self.assertRaises(RuntimeError, self.call, "--install", self.hash())
        self.assertEqual(ea.current(), self.before)

    def test_retry_after_failed_install(self):
        self.call("--prepare")
        self.verify.side_effect = [RuntimeError("bad"), None, None]
        self.assertRaises(RuntimeError, self.call, "--install", self.hash())
        self.call("--install", self.hash())
        self.assertTrue((ea.STAGE/"installed").is_file())

    def test_active_job_and_local_edit_stop(self):
        (self.root/"policy.py").write_bytes(b"edited")
        self.assertRaisesRegex(policy.Denied, "policy.py", self.call, "--prepare")
        con = sqlite3.connect(ea.DATABASE)
        con.execute("INSERT INTO jobs VALUES ('b','approval')")
        con.commit()
        con.close()
        self.assertRaisesRegex(policy.Denied, "b approval", self.call, "--prepare")


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite([Api("test_account_request")])
    for case in (Account, Install):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()
