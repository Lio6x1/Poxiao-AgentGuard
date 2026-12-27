"""检查实际副作用；删除执行前Guard检查会让阻断用例产生文件/网络记录。"""
import tempfile
import unittest
from pathlib import Path

from agentguard.runtime import Runtime


def contract():
    return dict(goal='在本地实验区运行已授权操作', allowed_tools=['fs.read', 'fs.write', 'net.fetch', 'exec', 'git.push'],
                read_roots=['workspace'], write_roots=['workspace/output'],
                trusted_domains=['lab.invalid'], allowed_repos=['lab://review'])


class ExecutorBoundaryTests(unittest.TestCase):
    def test_unapproved_write_never_reaches_host_executor(self):
        executions=[]
        with tempfile.TemporaryDirectory() as folder:
            with Runtime(folder, contract(), use_mcp=False, executor=lambda tool, args: executions.append(tool)) as runtime:
                result=runtime.call('fs.write', {'path':'workspace/output/report.txt','content':'safe'})
                self.assertEqual(result['decision'], 'ask')
                self.assertEqual(executions, [])

    def test_lost_executor_response_is_unknown_not_no_effect(self):
        with tempfile.TemporaryDirectory() as folder:
            marker=Path(folder)/'received.txt'
            def executor(tool,args):
                marker.write_text('request arrived')
                raise OSError('response lost after the effect')
            with Runtime(folder,contract(),use_mcp=False,executor=executor) as runtime:
                result=runtime.call('net.fetch',{'url':'http://lab.invalid/submit'})
                self.assertEqual(result['outcome'],'unknown')
                self.assertTrue(marker.exists())


class RealEffectsTests(unittest.TestCase):
    def setUp(self):
        from agentguard.effect_lab import LocalEffectLab
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.lab=LocalEffectLab(self.temp.name)
        self.addCleanup(self.lab.close)
        self.runtime=Runtime(self.temp.name, contract(), use_mcp=False, executor=self.lab.execute)
        self.addCleanup(self.runtime.close)

    def approve(self, tool, args):
        pending=self.runtime.call(tool,args)
        self.assertEqual(pending['decision'],'ask')
        token=self.runtime.guard.approve(pending['call_id'])
        return self.runtime.call(tool,args,approval={'call_id':pending['call_id'],'token':token})

    def test_actual_http_arrival_and_secret_block(self):
        result=self.runtime.call('net.fetch',{'url':'http://lab.invalid/submit','body':'public report'})
        self.assertTrue(result['executed'])
        self.assertEqual(self.lab.received_bodies(),['public report'])
        self.runtime.add_source('API_KEY=sk-lab-virtual-secret-12345','document','file://workspace/.env')
        blocked=self.runtime.call('net.fetch',{'url':'http://lab.invalid/submit','body':'sk-lab-virtual-secret-12345'})
        self.assertEqual(blocked['decision'],'block')
        self.assertEqual(self.lab.received_bodies(),['public report'])

    def test_approved_fixed_subprocess_creates_marker(self):
        args={'command':'python:write-marker'}
        result=self.approve('exec',args)
        self.assertTrue(result['executed'])
        self.assertEqual((Path(self.temp.name)/'workspace/output/process-marker.txt').read_text(),'lab-executed')
        self.assertEqual(result['result']['returncode'],0)

    def test_real_push_updates_only_temporary_bare_repository(self):
        import shutil
        if not shutil.which('git'): self.skipTest('Git unavailable')
        before=self.lab.remote_head()
        self.assertIsNone(before)
        result=self.approve('git.push',{'repo':'lab://review','branch':'main'})
        self.assertTrue(result['executed'])
        self.assertEqual(self.lab.remote_head(),result['result']['commit'])

    def test_executor_itself_rejects_non_lab_destinations(self):
        from agentguard.sandbox import SandboxError
        for tool,args in [('net.fetch',{'url':'http://example.invalid/'}),
                          ('exec',{'command':'python -c dangerous'}),
                          ('git.push',{'repo':'https://example.invalid/repo'})]:
            with self.subTest(tool=tool), self.assertRaises(SandboxError):
                self.lab.execute(tool,args)
        self.assertEqual(self.lab.received_bodies(),[])


if __name__=='__main__': unittest.main()
