"""Offline tests for extending an already bound target."""
import copy
import json
import sqlite3
import unittest
from unittest.mock import patch

import extend_options as eo
import hk06
import live_options
import policy
import stack
import test_catalog
from test_hk import I, S

NEW = "ami-000000000000000aa"


class Extend(test_catalog.Catalog):
    # Reuse the fake 06/04 services only, not the inherited cases.
    def setUp(self):
        super().setUp()
        self.initialize()
        cfg = json.loads(self.path.read_bytes())
        cfg["targets"][0].update(enabled=True, pipeline="test-pipeline", inbox="test-bucket")
        self.path.write_text(json.dumps(cfg), encoding="utf8")
        image = copy.deepcopy(self.ec2.describe_images.return_value["Images"][0])
        image.update(ImageId=NEW, CreationDate="2027")
        self.ec2.describe_images.return_value["Images"].append(image)
        spec = copy.deepcopy(self.ec2.describe_instance_types.return_value["InstanceTypes"][0])
        spec.update(InstanceType="t3.small")
        self.ec2.describe_instance_types.return_value["InstanceTypes"].append(spec)
        self.ec2.get_paginator.return_value.paginate.return_value[0]["InstanceTypeOfferings"].append(
            dict(InstanceType="t3.small", Location="ap-east-1a"))
        self.data.clear()
        self.data.update(live_options.read_options(self.ec2, hk06.ACCOUNT, hk06.REGION, "vpc-00000012"))
        root = self.path.parent
        self.paths = {"catalog.json": self.path, "api.py": root/"api.py", "form.html": root/"form.html"}
        for k in ("api.py", "form.html"):
            self.paths[k].write_bytes(b"installed")
        self.enterContext(patch.multiple(eo, STAGE=root/"b"/"options-plan", DATABASE=root/"jobs.sqlite"))
        self.enterContext(patch.multiple(eo.up, BACKUPS=root/"b", CFG=self.path, APP=root))
        self.verify9182 = self.enterContext(patch.object(eo.up, "verify"))
        with sqlite3.connect(eo.DATABASE) as con:
            con.execute("CREATE TABLE jobs(id TEXT, stage TEXT)")
            con.execute("INSERT INTO jobs VALUES ('a','failed')")
        con.close()
        self.enterContext(patch.object(eo.os, "geteuid", return_value=0, create=True))
        self.enterContext(patch.object(eo.os, "umask"))
        self.before = self.path.read_bytes()

    def worker(self, cmd, **kwargs):
        if cmd[0] == "systemctl":
            return None
        return super().worker(cmd, **kwargs)

    def call(self, mode, *answers):
        with patch("sys.argv", ["extend_options.py", mode]), patch("builtins.input", side_effect=answers), \
                patch.object(eo.sys, "stdin") as tty:
            tty.isatty.return_value = True
            eo.main()

    def plan(self):
        self.call("--prepare", "y", "1", "y", "1", "")

    def test_add_and_install(self):
        self.plan()
        self.assertEqual(self.path.read_bytes(), self.before)
        built = json.loads((eo.STAGE/"stack.json").read_bytes())
        self.assertIn(NEW, json.dumps(built["Resources"]["ApplyRole"]))
        self.assertRaises(ValueError, self.call, "--install", "wrong")
        self.assertEqual(self.path.read_bytes(), self.before)
        self.call("--install", built["Outputs"]["PolicyHash"]["Value"])
        old, new = json.loads(self.before), json.loads(self.path.read_bytes())
        p = new["targets"][0]["policy"]
        self.assertEqual(set(p["images"]), {I, NEW})
        self.assertEqual(p["types"], ["t3.micro", "t3.small"])
        self.assertEqual(p["users"], ["ops.hk"])
        inv = policy.inventory(self.ec2, p)
        self.assertEqual([len(inv["images"]), len(inv["types"])], [2, 2])
        new["targets"][0]["policy"] = old["targets"][0]["policy"]
        self.assertEqual(new, old)

    def test_old_image_no_longer_listed(self):
        self.data["options"]["images"] = [i for i in self.data["options"]["images"] if i["id"] == NEW]
        self.data["options"]["snapshot"] = policy.digest(
            {k: v for k, v in self.data["options"].items() if k != "snapshot"})
        self.plan()
        self.assertTrue((eo.STAGE/"stack.json").is_file())

    def test_nothing_selected(self):
        self.assertRaises(policy.Denied, self.call, "--prepare", "", "", "")
        self.assertFalse(eo.STAGE.exists())

    def test_active_job_and_drift_stop(self):
        self.plan()
        value = json.loads((eo.STAGE/"stack.json").read_bytes())["Outputs"]["PolicyHash"]["Value"]
        with sqlite3.connect(eo.DATABASE) as con:
            con.execute("INSERT INTO jobs VALUES ('b','approval')")
        con.close()
        with self.assertRaisesRegex(policy.Denied, "b approval"):
            self.call("--install", value)
        with sqlite3.connect(eo.DATABASE) as con:
            con.execute("DELETE FROM jobs WHERE id='b'")
        con.close()
        self.path.write_bytes(self.before+b" ")
        with self.assertRaisesRegex(policy.Denied, "重新"):
            self.call("--install", value)

    def test_iam_limit(self):
        t = json.loads(self.before)["targets"][0]
        n = next(iter(t["policy"]["networks"].values()))
        n["groups"] = ["sg-%017x" % i for i in range(1, 51)]
        n["subnets"] = ["subnet-%017x" % i for i in range(1, 51)]
        t["policy"]["images"] = {"ami-%017x" % i: dict(label="x", owner="123456789012") for i in range(1, 26)}
        t["policy"]["keys"] = ["key-%030d" % i for i in range(50)]
        self.assertRaises(policy.Denied, eo.template, t)


for name in [n for n in dir(test_catalog.Catalog) if n.startswith("test_")]:
    setattr(Extend, name, None)
del name


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(Extend(n) for n in vars(Extend) if n.startswith("test_") and getattr(Extend, n))


if __name__ == "__main__":
    unittest.main()
