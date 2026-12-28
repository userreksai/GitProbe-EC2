"""Offline tests from 06 discovery through the real catalog and stack builders."""
from argparse import Namespace
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

import hk06
import live_options
import policy
import prepare_catalog as pc
import stack
from test_hk import sample, V, S, G, I


class Catalog(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"catalog.json"
        self.orig = (pc.HERE/"catalog.example.json").read_bytes()
        self.path.write_bytes(self.orig)
        self.args = Namespace(repo="lab/private-requests", bot="test-bot", user="ops.hk",
                              appsmith=None, preview=False)
        ec2 = self.ec2 = sample()
        ec2.can_paginate.side_effect = lambda op: op == "describe_instance_type_offerings"
        ec2.describe_key_pairs.return_value["KeyPairs"][0]["KeyName"] = "demo-key.pem"
        ec2.describe_subnets.return_value["Subnets"].append(dict(
            ec2.describe_subnets.return_value["Subnets"][0], SubnetId="subnet-00000012", MapPublicIpOnLaunch=True))
        ec2.describe_security_groups.return_value["SecurityGroups"].append(dict(
            GroupId="sg-00000012", VpcId=V, GroupName="public", OwnerId=hk06.ACCOUNT,
            IpPermissions=[dict(Ipv6Ranges=[dict(CidrIpv6="::/0")])]))
        ec2.describe_vpcs.return_value["Vpcs"].append(dict(
            VpcId="vpc-00000012", State="available", IsDefault=False, OwnerId=hk06.ACCOUNT))
        self.data = live_options.read_options(ec2, hk06.ACCOUNT, hk06.REGION, "vpc-00000012")
        self.log = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(pc, "lab_url", return_value="http://127.0.0.1:9173"))
        self.enterContext(patch.object(pc, "load_options", return_value=self.data))
        self.enterContext(patch.object(hk06, "connect", return_value=self.ec2))
        self.proc = self.enterContext(patch.object(pc.subprocess, "run", side_effect=self.worker))

    def worker(self, cmd, **kwargs):
        self.assertEqual(kwargs["user"], "gitquery")
        self.assertEqual(kwargs["env"]["AWS_CONFIG_FILE"], "/etc/gitprobe-query/config")
        out = io.StringIO()
        with patch.object(sys, "path", sys.path.copy()), patch.object(sys, "stdin", io.StringIO(kwargs["input"])), \
                contextlib.redirect_stdout(out):
            exec(cmd[-1], {})
        return Mock(returncode=0, stdout=out.getvalue())

    def initialize(self, last="SAVE"):
        with patch("builtins.input", side_effect=["1", "1", "1", "1", "/t3.", "1", "1", last]):
            pc.prepare(self.args, self.path)

    def test_from_live_options_to_disabled_stack(self):
        self.initialize()
        cfg = json.loads(self.path.read_bytes())
        self.assertIsNone(cfg["appsmith"])
        self.assertEqual(cfg["repo"], self.args.repo)
        self.assertEqual(cfg["targets"][1:], json.loads(self.orig)["targets"][1:])
        hk = cfg["targets"][0]
        self.assertFalse(hk["enabled"])
        self.assertTrue(hk["auto_merge"])
        p = hk["policy"]
        self.assertEqual(p["keys"], ["demo-key.pem"])
        self.assertEqual(p["images"][I]["owner"], hk06.CANONICAL)
        self.assertEqual(p["networks"][V]["subnets"], [S])
        self.assertEqual(p["networks"][V]["groups"], [G])
        self.assertNotIn("snapshot", p)
        self.assertEqual(stack.build(hk)["Parameters"]["EnableApply"]["Default"], "false")
        self.assertEqual(self.path.with_name("catalog.json.initial").read_bytes(), self.orig)
        with self.assertRaisesRegex(policy.Denied, "已修改"):
            self.initialize()
        self.assertEqual(json.loads(self.path.read_bytes()), cfg)

    def test_preview_and_cancel(self):
        self.args.preview = True
        self.initialize()
        self.args.preview = False
        self.assertRaises(EOFError, self.initialize, "no")
        self.assertEqual(self.path.read_bytes(), self.orig)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_changed_key_aborts(self):
        self.ec2.describe_key_pairs.return_value["KeyPairs"][0]["KeyFingerprint"] = "new"
        with self.assertRaisesRegex(policy.Denied, "指纹"):
            self.initialize()
        self.assertEqual(self.path.read_bytes(), self.orig)

    def test_changed_group_aborts(self):
        self.ec2.describe_security_groups.return_value["SecurityGroups"][0]["IpPermissions"] = [
            dict(IpRanges=[dict(CidrIp="0.0.0.0/0")])]
        self.assertRaises(policy.Denied, self.initialize)
        self.assertEqual(self.path.read_bytes(), self.orig)

    def test_empty_networks_and_wrong_account(self):
        self.assertRaises(policy.Denied, pc.available_networks, self.data["options"]["networks"][:1])
        self.data["target"]["account"] = "111100001111"
        with self.assertRaisesRegex(policy.Denied, "目标不一致"):
            self.initialize()
        self.assertEqual(self.path.read_bytes(), self.orig)

    def test_eligibility_and_integrity(self):
        self.ec2.describe_images.return_value["Images"][0]["BlockDeviceMappings"].append({"VirtualName": "ephemeral0"})
        with self.assertRaisesRegex(policy.Denied, "单根盘"):
            self.initialize()
        self.data["options"]["max_disk"] = 500
        self.assertRaises(policy.Denied, pc.unpack, self.data)
        self.assertEqual(self.path.read_bytes(), self.orig)

    def test_selection_and_partial_inventory(self):
        rows = [{"id": "other"}, {"id": "t3.small"}, {"id": "t3.micro"}]
        with patch("builtins.input", side_effect=["/t3", "1", "2,2", "2，3"]):
            self.assertEqual(pc.choose("type", rows, ["id"]), rows[1:])
        self.initialize()
        p = json.loads(self.path.read_bytes())["targets"][0]["policy"]
        inv = policy.inventory(self.ec2, p)
        p["networks"][V]["subnets"].append("subnet-00000018")
        self.assertRaises(policy.Denied, pc.verify, p, self.data["options"], inv)

    def test_refuse_different_host(self):
        unit = "# GitProbe HK 06\nExecStart=/usr/bin/python3 --host 10.1.2.3 --port 9184 --workers 1"
        with patch.object(pc.subprocess, "check_output") as addresses:
            addresses.return_value = b"[]"
            self.assertRaises(policy.Denied, pc.endpoint, unit)
            addresses.return_value = b'[{"addr_info":[{"local":"10.1.2.3"}]}]'
            self.assertEqual(pc.endpoint(unit), "10.1.2.3")
            self.assertRaises(policy.Denied, pc.endpoint, unit.replace("10.1.2.3", "203.0.113.10"))


class Source(unittest.TestCase):
    def test_uses_local_api_key_once_and_refuses_redirects(self):
        with patch.object(pc, "UNIT", Mock()), patch.object(pc, "KEY", Mock()) as key, \
                patch.object(pc, "endpoint", return_value="10.1.2.3"), \
                patch.object(pc.http.client, "HTTPConnection") as connection, \
                contextlib.redirect_stdout(io.StringIO()) as log:
            key.read_text.return_value = "a"*64 + "\n"
            reply = connection.return_value.getresponse.return_value
            reply.status = 302
            self.assertRaisesRegex(policy.Denied, "HTTP 302", pc.load_options)
            connection.assert_called_once_with("10.1.2.3", 9184, timeout=70)
            connection.return_value.request.assert_called_once_with(
                "GET", "/api/v1/ec2/options", headers={"X-API-Key": "a"*64})
            reply.status = 200
            reply.read.return_value = b'{"scope":"account-readonly"}'
            self.assertEqual(pc.load_options(), {"scope": "account-readonly"})
            self.assertNotIn("a"*64, log.getvalue())


if __name__ == "__main__":
    unittest.main()
