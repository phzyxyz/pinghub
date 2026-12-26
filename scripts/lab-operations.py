"""No real account, deliveries, engine access or external client needed."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parents[1]/"plugins"/"operations"
spec = importlib.util.spec_from_file_location("ops",source/"ops.py")
ops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ops)


class Operations(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name).resolve()
        self.feeds = self.folder / "feeds"
        self.feeds.mkdir(mode=0o700)
        self.state = self.folder / "state"
        self.state.mkdir(mode=0o700)
        self.cfg = json.loads((source/"example.json").read_text())
        self.cfg.update(feeds=str(self.feeds), state=str(self.state))
        self.cfg["sources"]["storage"].update(path=str(self.folder), enabled=True)

    def cycle(self,t,send=None):
        return ops.cycle(self.cfg,self.state,self.feeds,t,send)

    def test_opt_in_and_real_disk(self):
        self.assertEqual(ops.validate(json.loads((source/"example.json").read_text())),set())
        with patch.object(ops,"command",side_effect=AssertionError), patch.object(ops,"http",side_effect=AssertionError):
            self.assertEqual(self.cycle(500)["unavailable"],0)
        path = self.feeds/"org.pinghub.storage.json"
        row = json.loads(path.read_text())
        self.assertGreater(row["availableBytes"],0)
        self.assertIsNone(row["growthBytesPerHour"])
        self.assertEqual(set(row),{"alert",*(x[0] for x in ops.CATALOG["storage"][2])})
        with self.assertRaises(ValueError):
            self.cycle(510)
        self.cycle(560)
        self.assertIsNotNone(json.loads(path.read_text())["growthBytesPerHour"])

    def test_schedule_lock_reopens_privately(self):
        for _ in range(2):
            with ops.exclusive(self.state):
                with self.assertRaises(OSError):
                    with ops.exclusive(self.state):
                        self.fail("Overlapping schedules must be refused")

    def test_private_inputs_and_redirect_refusal(self):
        path = self.folder/"secret"
        path.write_text("safe-test-value")
        if os.name != "nt":
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                ops.secret(path)
            path.chmod(0o600)
            alias = self.folder/"alias"
            alias.symlink_to(path)
            with self.assertRaises(ValueError):
                ops.secret(alias)
        self.assertEqual(ops.secret(path),"safe-test-value")
        with patch.object(ops.client,"HTTPSConnection") as fake:
            fake.return_value.getresponse.return_value.status = 302
            for url in ("http://example.org/","https://user@example.org/","https://example.org/"):
                with self.assertRaises(ValueError):
                    ops.http(url)
            self.assertEqual(fake.call_count,1)

    def test_scope_and_malformed_configuration(self):
        for key,value in [("enabled","true"),("command","bash"),("path","../data")]:
            self.cfg["sources"]["storage"][key] = value
            with self.assertRaises(ValueError):
                ops.validate(self.cfg)
            self.cfg["sources"]["storage"] = {"enabled":True,"path":str(self.folder)}
        self.cfg["rules"]=[dict(id="x",source="storage",metric="usedPercent",
                                op="above",threshold=80,recover=90,channels=[])]
        with self.assertRaises(ValueError):
            ops.validate(self.cfg)

    def test_flapping_retry_missing_and_recovery(self):
        for name in ("team","phone"):
            self.cfg["channels"][name]["enabled"] = True
        self.cfg["rules"]=[dict(id="full",source="storage",metric="usedPercent",
                                op="above",threshold=80,recover=70,samples=2,channels=["team","phone"])]
        sent = []
        def notify(c,event):
            sent.append((c["type"],event["status"],event["eventId"]))
            if len(sent)==1:
                raise TimeoutError()
        def storage(c):
            if value is None:
                raise OSError()
            return {"usedPercent":value}
        with patch.dict(ops.SOURCES,storage=storage):
            for i,value in enumerate([85,72,85,90,90,79,65,None,65,60,60]):
                result = self.cycle(1000+i*60,notify)
                if i==3:
                    self.assertEqual(result["pending"],1)
                if i==7:
                    self.assertEqual(result["incidents"],1)
                    self.assertEqual(result["unavailable"],1)
            self.assertEqual((result["delivered"],result["failed"],result["incidents"]),(4,1,0))
            self.assertEqual(len(sent),5)
            self.assertEqual(sent[0],sent[2])
            self.assertEqual([item[1] for item in sent],["firing"]*3+["recovered"]*2)
            self.assertNotIn("tokenFile",(self.state/"state.json").read_text())

    def test_container_counters_are_scoped_to_the_instance(self):
        cfg = {"container":"app","engine":"podman"}
        previous = {}
        def read(args):
            if "inspect" in args:
                return ident+"|true|"+str(restarts)+"|false|1048576|healthy"
            return "15.3%|512KiB / 1MiB"
        with patch.object(ops,"command",read):
            ident,restarts = "a"*64,2
            a = ops.sample("containers",cfg,previous,100)
            self.assertEqual(a["memoryPercent"],50)
            restarts = 4
            self.assertEqual(ops.sample("containers",cfg,previous,160)["newRestarts"],2)
            ident = "b"*64
            self.assertIsNone(ops.sample("containers",cfg,previous,220)["newRestarts"])

    def test_databases(self):
        with patch.object(ops,"private",return_value="private"),patch.object(ops,"command") as execute:
            execute.return_value = "12|2|5000|1|2|0.2"
            self.assertEqual(ops.postgres(dict(service="db",serviceFile="f"))["replayLag"],0.2)
            execute.side_effect = ["Threads_connected\t6\nThreads_running\t2\nQuestions\t239\nSlow_queries\t12","2\t1"]
            self.assertEqual(ops.mysql(dict(defaultsFile="f",replication=True))["failedChannels"],1)
            execute.side_effect = ["connected_clients:2\r\nused_memory:42\r\nmaster_link_status:down\r\n","5"]
            data = ops.redis(dict(host="localhost",slowlog=True))
            self.assertEqual((data["linkDown"],data["slowLog"]),(1,5))

    def test_kuma_and_cloudflare(self):
        with patch.object(ops,"http") as request,patch.object(ops,"secret",return_value="key"):
            request.return_value = ('monitor_status{monitor_id="7",monitor_name="a,b"} 1\n'
                                    'monitor_status{monitor_id="8"} 3\nmonitor_uptime_ratio{monitor_id="7",window="1d"} 0.99\n'
                                    'monitor_status{monitor_id="9"} 0\nmonitor_response_time{monitor_id="7"} 32\n')
            data = ops.kuma(dict(monitorIds=[7,8],metricsUrl="https://test.invalid/metrics",apiKeyFile="test"))
            self.assertEqual((data["maintenance"],data["down"],data["minUptime24h"]),(1,0,99))
            zone = dict(total=[dict(count=8,sum=dict(edgeResponseBytes=100))],
                        edge=[dict(count=3)],origin=[dict(count=2)],hits=[dict(count=4)])
            reply = lambda r: json.dumps({"data":{"viewer":{"zones":[r]}}})
            request.side_effect = [reply(zone),reply(dict(firewallEventsAdaptiveGroups=[])),
                                   json.dumps({"success":True,"result":[{"type":"A","name":"test.invalid","proxied":True}]})]
            cloud = ops.cloudflare(dict(zone="a"*32,tokenFile="test",hostname="test.invalid",dns=True,firewall=True))
            self.assertEqual((cloud["originErrors"],cloud["edgeErrors"],cloud["proxied"],cloud["hitPercent"]),(2,3,1,50))
            self.assertIn('clientRequestHTTPHost:"test.invalid"',request.call_args_list[1].args[2]["query"])

    def test_channel_payloads_offline(self):
        event = dict(rule="cpu",status="firing",source="containers",metric="cpuPercent",value=93)
        urls = {"telegram":"12:token","slack":"https://hooks.slack.com/services/A/B/C",
                "discord":"https://discord.com/api/webhooks/1/secret","ntfy":"https://ntfy.sh/test",
                "webhook":"https://example.org/webhook","email":"test"}
        with patch.object(ops,"http",return_value='{"ok":true}') as send, patch.object(ops.smtplib,"SMTP_SSL") as smtp:
            for c in self.cfg["channels"].values():
                with patch.object(ops,"secret",return_value=urls[c["type"]]):
                    ops.deliver(c,event)
            self.assertEqual(send.call_count,5)
            smtp.return_value.__enter__.return_value.send_message.assert_called_once()
            self.assertEqual(send.call_args_list[3].args[2]["allowed_mentions"],{"parse":[]})

    def test_bounded_output(self):
        with self.assertRaises(ValueError):
            ops.command([sys.executable,"-c","print('a'*66000)"])


if __name__=="__main__":
    unittest.main()

