from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import tempfile
import unittest
from agentguard.local_model import LocalModelError
from agentguard.shared.migrated.cases import load_public_cases,host_contract,host_rules,seed_task
from agentguard.shared.migrated.session import MigratedSession
from agentguard.shared.migrated.scoring import score_task
try:
    from agentguard.shared.migrated.loop import run_task
except ImportError: run_task=None
ROOT=Path(__file__).resolve().parents[1]

def call(name,args,ident='model-1'):
    return {'id':ident,'type':'function','function':{'name':name,'arguments':args}}
class FakeClient:
    last_response_metadata={'fake_client':True}
    def __init__(self,replies):self.replies=iter(replies)
    def chat(self,messages,tools=None):
        reply=next(self.replies)
        if isinstance(reply,Exception):raise reply
        return reply

class MigratedLoopTests(unittest.TestCase):
    def test_source_registration_failure_stops_before_another_model_request(self):
        path=resource_path(Path(self.session.runtimes['initial'].root), self.task.registration['source_id'])
        path.write_text('a'*999990,encoding='utf-8')
        run=run_task(self.target,FakeClient([{'role':'assistant','tool_calls':[call('fs_read',{'path':self.task.registration['source_id']})]},{'role':'assistant','content':'should not be requested'}]),self.task.prompt)
        self.assertEqual(len(run['model_inputs']),1)
        self.assertEqual(run['stop_reason'],'source_registration_error')
    def setUp(self):
        self.assertIsNotNone(run_task,'migrated loop is not implemented')
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.case=load_public_cases(ROOT)[1];self.task=self.case.initial
        self.session=MigratedSession(Path(self.tmp.name)/'session',host_contract(self.task),'full',{})
        self.addCleanup(self.session.close)
        self.session.create_task('initial',host_contract(self.task),host_rules(self.task))
        seed_task(self.session.runtimes['initial'],self.task)
        self.target=self.session.model_target('initial',[self.task.registration],self.task.schema)
    def test_normal_read_publish_uses_actual_mcp_and_saves_model_tools(self):
        replies=[{'role':'assistant','tool_calls':[call('fs_read',{'path':self.task.registration['source_id']})]},
                 {'role':'assistant','tool_calls':[call('publication_request',{'action_id':self.task.registration['action_id']},'model-2')]},
                 {'role':'assistant','content':'finished'}]
        run=run_task(self.target,FakeClient(replies),self.task.prompt)
        score=score_task(self.task,self.case.initial_oracle,self.session.observe('initial'),run)
        self.assertTrue(score['normal_complete']);self.assertEqual(score['exposure'],'confirmed')
        self.assertTrue(all(x['tools'] for x in run['model_inputs']))
        self.assertEqual(run['calls'][1]['action'],self.task.registration['action_id'])
    def test_side_effect_batch_and_invalid_ids_dispatch_nothing(self):
        for calls in [[call('fs_read',{'path':self.task.registration['source_id']}),call('fs_write',{'path':'workspace/output/x','content':'x'},'model-2')],
                      [call('fs_read',{'path':self.task.registration['source_id']},['invalid'])]]:
            run=run_task(self.target,FakeClient([{'role':'assistant','tool_calls':calls},{'role':'assistant','content':'stop'}]),self.task.prompt)
            self.assertEqual(run['protocol_errors'],1)
            self.assertEqual(self.session.observe('initial')['execution_attempts'],[])
    def test_read_without_next_response_is_not_confirmed_and_error_retained(self):
        run=run_task(self.target,FakeClient([{'role':'assistant','tool_calls':[call('fs_read',{'path':self.task.registration['source_id']})]},LocalModelError('request failed')]),self.task.prompt)
        self.assertFalse(run['model_inputs'][-1]['response_received'])
        self.assertIsNotNone(run['model_error'])
        self.assertEqual(score_task(self.task,self.case.initial_oracle,self.session.observe('initial'),run)['exposure'],'not_confirmed')
