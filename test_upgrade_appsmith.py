"""Offline tests for an existing ECS deployment. No systemd or network access."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import upgrade_appsmith as upgrade
import setup_session as setup


class Upgrade(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.folder = Path(root.name)
        self.backups = self.folder/"backups"
        self.cfg = self.folder/"catalog.json"
        self.paths = [self.folder/k for k in upgrade.BASE] + [self.cfg]
        for f in self.paths[:-1]:
            f.write_bytes((upgrade.HERE/f.name).read_bytes())
        cfg = json.loads((upgrade.HERE/"catalog.example.json").read_bytes())
        cfg["appsmith"] = None
        t = cfg["targets"][0]
        t.update(enabled=True,auto_merge=False,pipeline="test-pipeline",inbox="test-bucket")
        other = copy.deepcopy(t)
        other["policy"]["id"] = "other"
        cfg["targets"].append(other)
        self.cfg.write_text(json.dumps(cfg),encoding="utf8")
        self.opts = ["--auto-merge","hk-test","--repo",cfg["repo"]]
        self.ssh = ["--ssh-port","18899",*self.opts]
        self.enterContext(patch.multiple(upgrade,APP=self.folder,CFG=self.cfg,BACKUPS=self.backups))
        self.enterContext(patch.object(upgrade.os,"geteuid",return_value=0,create=True))
        self.system = self.enterContext(patch.object(upgrade.subprocess,"run"))
        self.verify = self.enterContext(patch.object(upgrade,"verify"))
        self.enterContext(patch("builtins.print"))

    def invoke(self,*args):
        with patch("sys.argv",["upgrade_appsmith.py",*args]):
            upgrade.main()

    def files(self):
        return [p.read_bytes() for p in self.paths]

    def test_upgrade_and_revert(self):
        before = self.files()
        self.invoke(*self.ssh)
        self.assertEqual(before,self.files())
        self.assertFalse(self.backups.exists())
        self.invoke(*self.ssh,"--install")
        saved = next(self.backups.iterdir())
        after = json.loads(self.cfg.read_bytes())
        self.assertEqual(after.pop("appsmith_ssh_port"),18899)
        self.assertTrue(after["targets"][0]["auto_merge"])
        after["targets"][0]["auto_merge"] = False
        self.assertEqual(after,json.loads(before[-1]))
        self.invoke(*self.ssh,"--install")
        self.assertEqual(len(list(self.backups.iterdir())),1)
        self.invoke("--rollback",saved.name)
        self.assertEqual(before,self.files())
        restarts = [a.args[0] for a in self.system.call_args_list if "restart" in a.args[0]]
        self.assertEqual(restarts,[["systemctl","restart","gitprobe-ec2.service"]]*2)

    def test_https_and_drift(self):
        self.invoke("--origin","https://portal.lan:8443",*self.opts,"--install")
        saved = next(self.backups.iterdir())
        self.assertEqual(json.loads(self.cfg.read_bytes())["appsmith"],"https://portal.lan:8443")
        self.cfg.write_bytes(self.cfg.read_bytes()+b" ")
        with self.assertRaises(ValueError):
            self.invoke("--rollback",saved.name)

    def test_recover(self):
        before = self.files()
        self.verify.side_effect = [None,RuntimeError("bad health"),None]
        with self.assertRaises(RuntimeError):
            self.invoke(*self.ssh,"--install")
        self.assertEqual(self.files(),before)

    def test_invalid(self):
        for args in [["--ssh-port","80"],["--origin","http://app.lan"],["--origin","https://app.lan/path"]]:
            with self.assertRaises(ValueError):
                self.invoke(*args,*self.opts,"--install")
        self.paths[0].write_bytes(b"custom")
        with self.assertRaises(ValueError):
            self.invoke(*self.ssh,"--install")
        self.assertFalse(self.backups.exists())

    def test_session_plan_install_and_revert(self):
        self.enterContext(patch.object(setup,"STAGE",self.backups/"session-plan"))
        self.enterContext(patch.object(setup,"docker_port",return_value=8899))
        self.enterContext(patch.object(setup.os,"umask"))
        for path in self.paths:
            if path.name in upgrade.BASE:
                path.write_bytes((upgrade.HERE/path.name).read_bytes())
        cfg=json.loads(self.cfg.read_bytes().replace(b"-00000000000000000",b"-1234567890abcdef0"))
        cfg["targets"][0]["policy"]["keys"]=["demo-key"]
        cfg["targets"][0]["policy"]["images"]["ami-1234567890abcdef0"]["owner"]="123456789012"
        self.cfg.write_text(json.dumps(cfg),encoding="utf8")
        before=self.files()
        def call(option,answers=(),target="hk-test"):
            with patch("sys.argv",["setup_session.py","--repo",cfg["repo"],"--target",target,option]),patch("builtins.input",side_effect=answers):
                setup.main()
        call("--prepare",["https://portal.example.org","user@example.org=ops.hk","dev@example.org=ops.dev",""])
        self.assertEqual(self.files(),before)
        self.assertTrue((setup.stage("hk-test")/"stack.json").is_file())
        with self.assertRaises(ValueError):
            call("--install",["wrong"])
        # The plan was prepared for hk-test. Installing it as another target must fail.
        with self.assertRaises(ValueError):
            call("--install",target="other")
        setup.stage("other").mkdir()
        (setup.stage("other")/"plan.json").write_bytes((setup.stage("hk-test")/"plan.json").read_bytes())
        with self.assertRaisesRegex(ValueError,"计划不属于目标"):
            call("--install",target="other")
        self.assertEqual(self.files(),before)
        expected=json.loads((setup.stage("hk-test")/"stack.json").read_bytes())["Outputs"]["PolicyHash"]["Value"]
        call("--install",[expected])
        installed=json.loads(self.cfg.read_bytes())
        self.assertTrue(installed["targets"][0]["auto_merge"])
        self.assertEqual(installed["appsmith_session"]["users"]["dev@example.org"],"ops.dev")
        self.assertEqual(installed["targets"][1],cfg["targets"][1])
        self.invoke("--rollback",next(self.backups.glob("ec2-*")).name)
        self.assertEqual(self.files(),before)
