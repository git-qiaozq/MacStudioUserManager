"""Offline developer environment tests. All writes are confined to temporary homes."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch, Mock
from macOS import app_bridge, dev_environment as env, dev_worker as worker


class DevelopmentTests(unittest.TestCase):
    def setUp(self):
        self.users = [dict(user="demo", name="测试", uid=7103, guid="GUID", identity=[1, 10])]
        self.info = dict(accounts=self.users, tools={"docker": "1.0"}, ready=True, cpu=20, memory=64)
        self.data = dict(users=["demo"], identities=[["demo","GUID"]], tools=["colima"],
                         upgrade=False, start=True, cpu=2, memory=4, disk=40)

    def test_plan_dependencies_and_no_implicit_upgrade(self):
        p = env.plan(self.data, self.info)
        self.assertEqual(p["tools"], ["colima","docker"])
        self.assertEqual(p["install"], ["colima"])
        self.assertFalse(p["upgrade"])
        self.assertEqual(env.plan(dict(self.data, upgrade=True),self.info)["upgrade"], ["docker"])
        self.assertNotEqual(p["token"],env.plan(dict(self.data,cpu=4),self.info)["token"])
        self.assertNotEqual(p["token"],env.plan(self.data,dict(self.info,tools={}))["token"])
        self.assertEqual(env.plan(dict(self.data,tools=["maven"],start=False),self.info)["install"],
                         ["maven","openjdk"])

    def test_bad_requests_rejected(self):
        for changes in (dict(tools=["--help"]),dict(tools=["docker;id"]),dict(users=["root"]),
                        dict(users=["demo","demo"]),dict(identities=[["demo","REPLACED"]]),
                        dict(memory=0),dict(cpu=True),dict(disk=4096),dict(tools=[]),dict(tools=["node"]),
                        dict(users=[],identities=[]),dict(upgrade=1)):
            with self.subTest(changes), self.assertRaises(ValueError):
                env.plan(dict(self.data,**changes),self.info)
        with self.assertRaises(ValueError):
            env.plan(self.data,self.info,status=True)
        with self.assertRaises(ValueError):
            env.plan(self.data,dict(self.info,ready=False))

    def test_bridge_read_only_and_simulation(self):
        for action in ["devInfo","devUpdates","devApply","devStatus","devPlan"]:
            with self.assertRaises(ValueError),patch.object(app_bridge,"development") as dev:
                app_bridge.prepare(dict(action=action,user="labadmin",demo=True))
            dev.assert_not_called()
        with patch.object(app_bridge.subprocess,"run",return_value=Mock(returncode=0,stdout=b"{}")) as run:
            app_bridge.prepare(dict(action="devPlan",user="labadmin",demo=False,development=self.data))
            self.assertIn("-T",run.call_args.args[0])
        cmd=app_bridge.prepare(dict(action="devApply",user="labadmin",demo=False,development=self.data))
        self.assertIn("-tt",cmd)
        self.assertIn("-oStrictHostKeyChecking=yes",cmd)

    def test_status_cannot_start_or_install(self):
        status=env.plan(dict(self.data,tools=[],start=False),self.info,status=True)
        with patch.object(env,"brew") as brew, patch.object(env,"worker",return_value={}) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            env.execute(Mock(),status,True)
        brew.assert_not_called()
        self.assertFalse(run.call_args.args[-1])

    def test_drops_root_and_clears_environment(self):
        info=SimpleNamespace(pw_name="demo",pw_dir="/Users/demo",pw_uid=7103,pw_gid=20)
        with patch.object(env.pwd,"getpwnam",return_value=info),patch.object(env.pwd,"getpwuid",return_value=info), \
                patch.object(env.os,"getgrouplist",return_value=[20,7102]),patch.object(env.os,"geteuid",return_value=0), \
                patch.object(env.subprocess,"run") as run:
            env.as_user("demo",7103,["/usr/bin/python3"],10)
            args=run.call_args.kwargs
            self.assertEqual((args["user"],args["group"],args["extra_groups"]),(7103,20,[20,7102]))
            self.assertEqual(args["env"]["HOME"],"/Users/demo")
            self.assertNotIn("SSH_AUTH_SOCK",args["env"])
            self.assertIs(args["stdin"],subprocess.DEVNULL)
            with self.assertRaises(ValueError):
                env.as_user("demo",7104,["/bin/echo"],10)
            run.assert_called_once()

    def test_batch_partial_failure(self):
        self.users.append(dict(self.users[0],user="demo2",uid=7104,guid="GUID2"))
        spec=env.plan(dict(self.data,users=["demo","demo2"],identities=[["demo","GUID"],["demo2","GUID2"]]),self.info)
        with patch.object(env,"brew",return_value=Mock(returncode=0)) as brew, \
                patch.object(env,"installed",return_value={"docker":"1","colima":"1"}), \
                patch.object(env,"worker",side_effect=[ValueError("用户冲突"),dict(docker="运行中")]) as run, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            env.execute(Mock(),spec,False)
        brew.assert_called_once_with("install",["colima"])
        self.assertEqual(run.call_count,2)
        events=[json.loads(l[11:]) for l in out.getvalue().splitlines() if l]
        self.assertEqual(events[-1]["errors"],1)
        self.assertEqual(events[-2]["user"],"demo2")

    def test_global_failure_stops_personal_setup(self):
        with patch.object(env,"brew",return_value=Mock(returncode=1)),patch.object(env,"worker") as work, \
                contextlib.redirect_stdout(io.StringIO()),self.assertRaises(ValueError):
            env.execute(Mock(),env.plan(self.data,self.info),False)
        work.assert_not_called()


class HomeTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.home=Path(d.name)
        self.prefix=self.home / "prefix"
        patcher=patch.object(worker,"PREFIX",self.prefix)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_idempotent_and_preserve(self):
        rc=self.home/".zshrc"
        rc.write_text("# original")
        rc.chmod(0o600)
        for tools in [["openjdk","node"],["go","node"],["go"]]:
            worker.configure(self.home,tools,env.TOOLS)
        self.assertTrue(rc.read_text().startswith("# original\n"))
        self.assertEqual(rc.read_bytes().count(worker.SOURCE),1)
        self.assertEqual(worker.installed(self.home,env.TOOLS),{"openjdk","node","go"})
        self.assertTrue(worker.attached(self.home))
        self.assertEqual(worker.inspect(self.home,env.TOOLS)["docker"],"未初始化")
        self.assertEqual(subprocess.run(["/bin/zsh","-fn"],input=worker.profile(set(env.TOOLS))).returncode,0)

    def test_never_overwrite_shell_link_or_user_edits(self):
        target=self.home/"important"
        target.write_text("unchanged")
        rc=self.home/".zshrc"
        rc.symlink_to(target)
        with self.assertRaises(OSError):
            worker.configure(self.home,["node"],env.TOOLS)
        self.assertEqual(target.read_text(),"unchanged")
        rc.unlink()
        worker.configure(self.home,["node"],env.TOOLS)
        managed=self.home/worker.STATE/"env.zsh"
        managed.write_text("edited")
        with self.assertRaises(ValueError):
            worker.configure(self.home,["go"],env.TOOLS)
        self.assertEqual(managed.read_text(),"edited")

    def test_conflicting_plugin(self):
        plugin=self.prefix/"opt/docker-compose/bin/docker-compose"
        plugin.parent.mkdir(parents=True)
        plugin.touch(mode=0o755)
        folder=worker.safe_folder(self.home,".docker","cli-plugins")
        link=folder/"docker-compose"
        link.write_text("don't replace")
        with self.assertRaisesRegex(ValueError,"未覆盖"):
            worker.configure(self.home,["docker-compose"],env.TOOLS)
        self.assertEqual(link.read_text(),"don't replace")
        link.unlink()
        worker.configure(self.home,["docker-compose"],env.TOOLS)
        self.assertEqual(link.resolve(),plugin.resolve())

    def test_new_vm_uses_limits_existing_vm_preserved(self):
        with patch.object(worker,"docker_ready",side_effect=[False,True,False,True,True]), \
                patch.object(worker.subprocess,"run",return_value=Mock(returncode=0)) as run:
            worker.start_vm(self.home,dict(cpu=2,memory=4,disk=40))
            self.assertEqual(run.call_args.args[0][-6:],["--cpu","2","--memory","4","--disk","40"])
            vm=worker.safe_folder(self.home,".colima","default")/"colima.yaml"
            vm.write_text("cpu: 4\nmemory: 8\ndisk: 60\nruntime: docker\nsecret: hidden\n")
            self.assertNotIn("secret",worker.vm_config(self.home))
            worker.start_vm(self.home,{})
            self.assertNotIn("--cpu",run.call_args.args[0])
            worker.start_vm(self.home,{})
            self.assertEqual(run.call_count,2)
