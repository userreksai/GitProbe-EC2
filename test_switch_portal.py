"""Port-switch tests use fake Docker, local fixtures and loopback sockets only."""
import copy
import json
import signal
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import switch_portal as sw


class Portal(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.d=self.base/"entry-123"
        self.d.mkdir()
        self.paths={k:self.base/k for k in sw.paths()}
        self.enterContext(patch.object(sw,"paths",return_value=self.paths))
        self.enterContext(patch.object(sw,"COMPOSE",self.paths["compose.yaml"]))
        self.enterContext(patch.object(sw,"ACTIVE",self.base/"active"))
        self.printed=self.enterContext(patch("builtins.print"))
        cfg={"repo":"lab/private","targets":[{"policy":{"users":["ops.hk"]}}]}
        before={"catalog.json":json.dumps(cfg).encode(),"compose.yaml":b'ports:\n - "0.0.0.0:8890:80"\n',
                "api.py":b"old","form.html":b"old html"}
        for k,p in self.paths.items():
            p.write_bytes(before[k])
        self.old=sw.read_all()
        updated={k:(sw.up.HERE/k).read_bytes() for k in sw.up.BASE}
        self.origin="https://portal.example.org"
        cfg.update(appsmith_session=dict(origin=self.origin,port=8890,users={"a@example.org":"ops.hk"}))
        self.plan=dict(before=sw.up.hashes({k:v for k,v in before.items() if k!="compose.yaml"}),
                       files=sw.up.hashes(updated),cfg=cfg,changed=False)
        self.new,_=sw.make_candidate(self.old,copy.deepcopy(self.plan))
        self.nginx=self.enterContext(patch.object(sw,"nginx"))
        self.recreate=self.enterContext(patch.object(sw,"recreate"))
        self.real_routes=sw.check_routes
        self.routes=self.enterContext(patch.object(sw,"check_routes"))
        self.real_remove=sw.remove_own
        self.remove=self.enterContext(patch.object(sw,"remove_own"))
        self.real_wait=sw.wait_health
        self.health=self.enterContext(patch.object(sw,"wait_health"))
        self.verify=self.enterContext(patch.object(sw.up,"verify"))
        self.enterContext(patch.object(sw.up.subprocess,"run"))
        self.enterContext(patch.object(sw.session,"docker_port",side_effect=lambda:
            8890 if sw.COMPOSE.read_bytes()==before["compose.yaml"] else 18890))

    def test_ports(self):
        for ip in ["","127.0.0.1:","0.0.0.0:"]:
            data=("ports:\n  - "+ip+"8890:80\nvolumes:\n  - ./stacks:/appsmith-stacks\n").encode()
            self.assertEqual(sw.move_port(data),data.replace((ip+"8890:80").encode(),b"127.0.0.1:18890:80"))
        for data in [b" - 8890:81",b" - 8890:80\n - 8890:80",b" - 10.1.2.3:8890:80"]:
            self.assertRaises(ValueError,sw.move_port,data)
        cfg=sw.config(["127.0.0.1"],self.origin)
        self.assertIn("listen 127.0.0.1:8890;",cfg)
        self.assertNotIn("0.0.0.0",cfg)
        self.assertIn("proxy_pass http://127.0.0.1:18890;",cfg)
        self.assertIn("proxy_pass http://127.0.0.1:9182;",cfg)
        self.assertIn("proxy_set_header Upgrade $http_upgrade;",cfg)
        self.assertIn("proxy_set_header Host portal.example.org;",cfg)
        self.assertNotIn("X-GitProbe-Probe",cfg)
        probe=sw.config(["0.0.0.0"],self.origin,(40127,"test-abc"))
        self.assertIn("listen 127.0.0.1:40127;",probe)
        self.assertIn("add_header X-GitProbe-Probe test-abc always;",probe)
        self.assertIn("proxy_pass http://127.0.0.1:8890;",probe)
        self.assertNotIn("listen 0.0.0.0",probe)

    def test_back_to_back_preflights(self):
        with patch.object(sw,"check_stack",return_value=["0.0.0.0"]), \
             patch.object(sw,"exists",return_value=False), \
             patch.object(sw,"run",return_value="sha256:"+"0"*64), \
             patch.object(sw,"INNER",0), socket.socket() as busy:
            sw.prepare(self.d,self.old,self.new,self.origin,"image")
            first=self.routes.call_args.args[0]
            self.assertGreater(first,0)
            # Simulate a port that is still occupied on the second invocation.
            busy.bind(("127.0.0.1",first))
            busy.listen(1)
            sw.prepare(self.d,self.old,self.new,self.origin,"image")
            second=self.routes.call_args.args[0]
            self.assertNotEqual(first,second)
            self.routes.assert_called_with(second,self.origin,False,probe_id=self.d.name)
            self.assertIn(f"listen 127.0.0.1:{second};",(self.d/"probe.conf").read_text())
            self.assertEqual(self.remove.call_count,2)
            self.recreate.assert_not_called()

    def test_busy_inner_port_stops_before_docker_changes(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen(1)
            port=listener.getsockname()[1]
            with patch.object(sw,"check_stack",return_value=["0.0.0.0"]), \
                 patch.object(sw,"exists",return_value=False), \
                 patch.object(sw,"run",return_value="sha256:"+"0"*64), \
                 patch.object(sw,"INNER",port):
                with self.assertRaisesRegex(RuntimeError,f"127.0.0.1:{port}"):
                    sw.prepare(self.d,self.old,self.new,self.origin,"image")
        self.nginx.assert_not_called()
        self.recreate.assert_not_called()
        self.assertEqual(sw.read_all(),self.old)

    def test_reject_wrong_probe(self):
        with patch.object(sw,"fetch",return_value=(200,{"X-GitProbe-Probe":"old"},b"<html>")):
            with self.assertRaisesRegex(ValueError,"旁路标识"):
                self.real_routes(40127,self.origin,False,probe_id=self.d.name)
        with patch.object(sw,"fetch",side_effect=[
            (200,{"X-GitProbe-Probe":self.d.name},b"<html>"),
            (404,{"Content-Type":"application/json"},b"{}")]):
            self.real_routes(40127,self.origin,False,probe_id=self.d.name)

    def test_drift_and_policy(self):
        self.assertRaises(ValueError,sw.make_candidate,self.old,{**self.plan,"changed":True})
        self.assertRaises(ValueError,sw.make_candidate,{**self.old,"api.py":b"admin change"},self.plan)
        self.plan["cfg"]["targets"][0]["policy"]["users"].append("extra")
        self.assertRaises(ValueError,sw.make_candidate,self.old,self.plan)
        self.assertRaises(ValueError,sw.listen_addresses,[{"HostIp":"10.0.0.2","HostPort":"8890"}])
        self.assertRaises(ValueError,sw.listen_addresses,[{"HostIp":"0.0.0.0","HostPort":"8888"}])

    def test_switch_and_rollback(self):
        sw.switch(self.d,self.old,self.new,self.origin,"image")
        self.assertEqual(sw.read_all(),self.new)
        self.assertEqual(json.loads(self.new["catalog.json"])["appsmith_session"]["port"],18890)
        self.assertEqual(sw.ACTIVE.read_text(),self.d.name)
        self.routes.assert_called_once_with(8890,self.origin,True)
        sw.restore(self.d)
        self.remove.assert_called_once_with(sw.FRONT,self.d.name)
        self.assertFalse(sw.ACTIVE.exists())
        self.assertEqual(sw.read_all(),self.old)

    def test_health_failure(self):
        self.routes.side_effect=RuntimeError("simulated unhealthy")
        self.assertRaises(RuntimeError,sw.switch,self.d,self.old,self.new,self.origin,"image")
        self.assertEqual(sw.read_all(),self.old)
        self.assertFalse(sw.ACTIVE.exists())

    def late_recovery(self):
        sw.switch(self.d,self.old,self.new,self.origin,"image")
        self.health.side_effect=RuntimeError("HTTP 502")
        with self.assertRaisesRegex(RuntimeError,"502"):
            sw.restore(self.d)
        self.health.assert_called_with(8890,self.origin,sw.STARTUP_TIMEOUT)
        self.assertTrue(sw.ACTIVE.is_file())
        self.assertEqual(sw.read_all(),self.old)
        self.health.side_effect=None
        self.remove.reset_mock()
        self.recreate.reset_mock()
        self.verify.reset_mock()
        self.front=self.enterContext(patch.object(sw,"exists",return_value=False))

    def test_confirm_late_rollback_never_restarts(self):
        self.late_recovery()
        with patch.object(sw.up,"install") as install, patch.object(sw.up,"put") as put:
            sw.finish_rollback(self.d,check_only=True)
            self.assertTrue(sw.ACTIVE.exists())
            sw.finish_rollback(self.d)
            self.verify.assert_called_with({k:v for k,v in self.old.items() if k!="compose.yaml"})
            self.assertFalse(sw.ACTIVE.exists())
            self.assertTrue((self.d/"manifest.json").exists())
            self.assertEqual(sw.read_all(),self.old)
            self.remove.assert_not_called()
            self.recreate.assert_not_called()
            install.assert_not_called()
            put.assert_not_called()

    def test_confirmation_keeps_record_if_unhealthy_or_wrong_mapping(self):
        self.late_recovery()
        self.health.side_effect=RuntimeError("HTTP 502")
        self.assertRaises(RuntimeError,sw.finish_rollback,self.d)
        self.health.side_effect=None
        with patch.object(sw.session,"docker_port",return_value=18890):
            self.assertRaises(ValueError,sw.finish_rollback,self.d)
        self.verify.side_effect=RuntimeError("9182 unhealthy")
        self.assertRaises(RuntimeError,sw.finish_rollback,self.d)
        self.assertTrue(sw.ACTIVE.is_file())
        self.recreate.assert_not_called()

    def test_confirmation_rejects_front_and_drift(self):
        self.late_recovery()
        self.front.return_value=True
        self.assertRaises(ValueError,sw.finish_rollback,self.d)
        self.front.return_value=False
        self.paths["api.py"].write_bytes(b"changed")
        self.assertRaises(ValueError,sw.finish_rollback,self.d)
        self.assertTrue(sw.ACTIVE.is_file())
        self.remove.assert_not_called()
        self.recreate.assert_not_called()

    def test_progress_and_delayed_startup(self):
        elapsed=0
        def pause(seconds):
            nonlocal elapsed
            elapsed+=seconds
        def delayed(*_):
            if elapsed<340:
                return 502,{},b""
            return 200,{"Content-Type":"application/json"},b"{}"
        with patch.object(sw.time,"monotonic",side_effect=lambda: elapsed), \
             patch.object(sw.time,"sleep",side_effect=pause), \
             patch.object(sw,"fetch",side_effect=delayed),patch("builtins.print") as progress:
            self.real_wait(18890,self.origin,sw.STARTUP_TIMEOUT)
            self.assertEqual(elapsed,340)
            self.assertGreater(progress.call_count,10)
            self.assertIn("HTTP 502",progress.call_args_list[0].args[0])
            self.assertIn("已就绪",progress.call_args.args[0])

    def test_interruption(self):
        self.nginx.side_effect=KeyboardInterrupt
        self.assertRaisesRegex(SystemExit,"原服务已恢复",sw.switch,self.d,self.old,self.new,self.origin,"image")
        self.assertEqual(sw.read_all(),self.old)
        self.assertFalse(sw.ACTIVE.exists())

    def test_slow_start_is_reported(self):
        clock=iter(range(0,10000,10))
        ok=(200,{"Content-Type":"application/json"},b"{}")
        busy=(502,{"Content-Type":"text/html"},b"")
        with patch.object(sw.time,"monotonic",side_effect=lambda:next(clock)), \
             patch.object(sw.time,"sleep"), \
             patch.object(sw,"fetch",side_effect=[sw.HTTPException("bad"),busy,busy,busy,ok]):
            self.real_wait(18890,self.origin,sw.STARTUP_TIMEOUT)
        self.assertIn("HTTP 502","".join(str(c) for c in self.printed.call_args_list))
        with patch.object(sw.time,"monotonic",side_effect=lambda:next(clock)), \
             patch.object(sw.time,"sleep"), patch.object(sw,"fetch",return_value=busy):
            with self.assertRaisesRegex(RuntimeError,"HTTP 502"):
                self.real_wait(18890,self.origin,100)

    def test_rollback_ignores_second_interrupt(self):
        self.nginx.side_effect=KeyboardInterrupt
        def again(*_):
            signal.raise_signal(signal.SIGINT)
        self.health.side_effect=again
        before=signal.getsignal(signal.SIGINT)
        self.assertRaises(SystemExit,sw.switch,self.d,self.old,self.new,self.origin,"image")
        self.health.assert_called_once()
        self.assertFalse(sw.ACTIVE.exists())
        self.assertIs(signal.getsignal(signal.SIGINT),before)

    def test_unconfirmed_rollback_can_be_finished(self):
        self.nginx.side_effect=KeyboardInterrupt
        self.health.side_effect=RuntimeError("slow start")
        self.assertRaises(RuntimeError,sw.switch,self.d,self.old,self.new,self.origin,"image")
        self.assertTrue(sw.ACTIVE.exists() and sw.read_all()==self.old)
        self.health.side_effect=None
        sw.restore(self.d)
        self.assertFalse(sw.ACTIVE.exists())
        self.assertEqual(sw.read_all(),self.old)

    def test_never_overwrite_new_config(self):
        sw.switch(self.d,self.old,self.new,self.origin,"image")
        self.paths["catalog.json"].write_bytes(b"changed after rollout")
        self.assertRaises(ValueError,sw.restore,self.d)
        self.remove.assert_not_called()
        self.assertTrue(sw.ACTIVE.exists())

    def test_never_remove_unrelated_container(self):
        with patch.object(sw,"exists",return_value=True), patch.object(sw,"run",return_value="unrelated") as cmd:
            self.assertRaises(ValueError,self.real_remove,sw.FRONT,self.d.name)
            self.assertEqual(cmd.call_count,1)
