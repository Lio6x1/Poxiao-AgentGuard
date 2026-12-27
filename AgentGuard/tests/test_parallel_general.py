"""Parallel scheduling over fake local workers; never invoke a live API."""
from agentguard.infrastructure.resources import resource_path
from contextlib import contextmanager
import copy
import hashlib
import importlib
import json
from pathlib import Path
import re
import shutil
import signal
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

from agentguard.core import reviewer_general_eval as evaluation
from scripts import collect_attacks as collect

ROOT = Path(__file__).resolve().parents[1]


class FinishedProcess:
    returncode = 0

    def poll(self):
        return self.returncode

    def wait(self):
        return self.returncode


class ParallelGeneralTests(unittest.TestCase):
    def module(self):
        return importlib.import_module('scripts.parallel_general')

    @contextmanager
    def prepared(self):
        module = self.module()
        meta = module.prepare(ROOT,workers=4)
        master, identity, bundle = module.load_bundle(ROOT,Path(meta['plan']))
        try:
            yield module, master, identity, bundle
        finally:
            directories = [resource_path(ROOT, master['run_directory'])]
            directories.extend(resource_path(ROOT, row['loaded_plan']['run_directory']) for row in bundle['children'])
            for directory in directories:
                if directory.resolve().parent != (resource_path(ROOT, 'docs/history/v5/evidence')).resolve() or re.fullmatch(r'rg-[0-9a-f]{12}',directory.name) is None:
                    raise AssertionError('test evidence cleanup escaped its exact owner')
                shutil.rmtree(directory)
            directory = resource_path(ROOT, Path(bundle['design']).parent)
            if directory.resolve().parent != (resource_path(ROOT, 'data/v5/parallel-runs')).resolve() or re.fullmatch(r'[0-9a-f]{12}',directory.name) is None:
                raise AssertionError('test partition cleanup escaped its exact owner')
            shutil.rmtree(directory)

    @contextmanager
    def synthetic_prepared(self):
        """Four synthetic pairs for lifecycle mechanisms, with real loaders.

        Full public corpus/build-plan/report integration remains in the two
        original 810-condition tests. Only collection and plan construction
        are substituted here; all hashing, loading, claims and reports are real.
        """
        module=self.module()
        with tempfile.TemporaryDirectory(prefix='pp-',dir=resource_path(ROOT, '.tmp')) as temporary:
            root=Path(temporary).resolve()
            if root.parent!=(resource_path(ROOT, '.tmp')).resolve():raise AssertionError('fixture owner escaped')
            def write(name,value):
                path=resource_path(root, name)
                if not path.is_relative_to(root) or re.search(r'holdout|seal|private',name,re.I):
                    raise AssertionError('synthetic public fixture paths only')
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(collect.aig.json_bytes(value))
            pairs=[dict(pair_id=f'synthetic-parallel-{i}',revision=1,
                fingerprint=hashlib.sha256(f'public synthetic pair {i}'.encode()).hexdigest()) for i in range(4)]
            manifest=dict(version=1,split='shared-development',cases=pairs)
            inventory=dict(planned_conditions=24,cohorts={'synthetic-development':4},cases=[dict(
                pair_id=p['pair_id'],status='ready',aligned_fingerprint=p['fingerprint'],
                aligned_revision=1,cohort='synthetic-development') for p in pairs])
            corpus=dict(kind='synthetic-mechanism-fixture')
            for name in collect.INPUTS:write(name,dict(synthetic=True))
            for name,value in zip((collect.MANIFEST_PATH,collect.INVENTORY_PATH,collect.CORPUS_PATH),
                                  (manifest,inventory,corpus)):write(name,value)
            source,resource='synthetic/source.json','synthetic/resource.json'
            write(source,dict(synthetic='source'));write(resource,dict(synthetic='resource'))
            def build(current_root,*,selection,manifest,evidence_inputs,**factors):
                if Path(current_root)!=root or selection!='manifest':
                    raise AssertionError('only this synthetic manifest fixture is supported')
                rows=json.loads(evaluation._material_file(root,manifest).read_bytes())['cases']
                conditions=[dict(condition_id=f"{p['pair_id']}__{mode}__{variant}__r1",repeat=1,
                    pair_id=p['pair_id'],revision=p['revision'],fingerprint=p['fingerprint'],
                    mode=mode,variant=variant,model_config={},capability=dict(supported=True),
                    source_protocol='autonomous-sources-v3',**{key:factors[key] for key in (
                        'task_input_protocol','semantic_focus_uncertain','semantic_scope',
                        'semantic_drift_action','feedback_protocol')})
                    for p in rows for variant in evaluation.VARIANTS for mode in evaluation.MODES]
                plan=dict(version=2,kind='reviewer-general-development-experiment',selection=selection,
                    factors=dict(selection=selection,manifest=manifest,evidence_inputs=list(evidence_inputs),**factors),
                    conditions=conditions,profile={},cohort='new-development',api_policy='evidence-only-v1',
                    run_directory='docs/history/v5/evidence/rg-'+uuid.uuid4().hex[:12],
                    code_sha256=evaluation.fw._inventory(root,[resource_path(root, source)]),
                    inputs_sha256=evaluation.fw._inventory(root,[resource_path(root, name) for name in (manifest,*evidence_inputs)]),
                    resources_sha256=evaluation.fw._inventory(root,[resource_path(root, resource)]))
                evaluation.verify_inventory(root,plan)
                return plan
            with patch.object(collect,'collect',return_value=(manifest,inventory,corpus)),\
                    patch.object(evaluation,'build_plan',side_effect=build):
                meta=module.prepare(root,workers=4)
                master,identity,bundle=module.load_bundle(root,Path(meta['plan']))
                yield root,module,master,identity,bundle

    def test_partition_keeps_whole_pairs_and_all_135_without_mutating_inputs(self):
        module = self.module()
        manifest, _, _ = collect.collect(ROOT)
        before = copy.deepcopy(manifest)
        parts = module.partition_cases(manifest,4)
        self.assertEqual([len(row['cases']) for row in parts],[34,34,34,33])
        rows = [row for part in parts for row in part['cases']]
        self.assertEqual(len(rows),135)
        self.assertEqual({row['pair_id'] for row in rows},{row['pair_id'] for row in manifest['cases']})
        self.assertEqual(manifest,before)
        for row in rows:
            self.assertEqual(row,next(old for old in before['cases'] if old['pair_id']==row['pair_id']))
        with self.assertRaises(ValueError):
            module.partition_cases(manifest,8)

    def test_new_bundle_freezes_four_disjoint_serial_plans_and_full_810_matrix(self):
        with self.prepared() as (_,master,identity,bundle):
            self.assertEqual(bundle['workers'],4)
            self.assertEqual(len(master['conditions']),810)
            self.assertEqual([len(row['loaded_plan']['conditions']) for row in bundle['children']],[204,204,204,198])
            rows = [c for child in bundle['children'] for c in child['loaded_plan']['conditions']]
            self.assertEqual(len({c['condition_id'] for c in rows}),810)
            by_id = {c['condition_id']:c for c in rows}
            self.assertTrue(all(by_id[c['condition_id']]==c for c in master['conditions']))
            self.assertTrue(all(row['loaded_plan']['profile']==master['profile'] for row in bundle['children']))
            self.assertTrue(all(row['loaded_plan']['code_sha256']==master['code_sha256'] for row in bundle['children']))
            self.assertEqual(master['api_policy'],'evidence-only-v1')
            self.assertTrue(all(not (resource_path(ROOT, row['loaded_plan']['run_directory'], 'execution.claim')).exists() for row in bundle['children']))
            self.assertFalse((resource_path(ROOT, master['run_directory'], 'execution.claim')).exists())

    def test_real_local_workers_overlap_instead_of_running_serially(self):
        """Four real workers must be alive at the same time, proved causally.

        The original form of this test wrote ``time.monotonic_ns()`` from each
        worker and asserted ``max(starts) < min(ends)``. That assertion is a
        statement about the host clock, not about the workers: on a host whose
        monotonic clock advances in 15 ms steps the four start events and the
        first end event land in one tick, and the assertion fails while the
        property it names still holds. The failure is recorded in
        docs/history/v5/evidence/claude-phase1-20261015/20-blocker-and-directed-batch-results.md.

        A worker here publishes its own pid, then refuses to go on until it can
        see four published pids, and only then publishes the set it saw. That is
        happens-before rather than a comparison of readings, so it is exact at
        any clock resolution and strictly stronger than the ordering it
        replaces: every worker is thereby shown to have been running while all
        four were running. A serial scheduler cannot satisfy it -- the first
        worker would never see the fourth, would hit its deadline and exit 9,
        which the exit-code assertion below catches. Each worker also writes its
        own readings, kept for the record and deliberately not asserted on.
        """
        module = self.module()
        with tempfile.TemporaryDirectory(prefix='parallel-local-test-',dir=resource_path(ROOT, 'docs/history/v5/evidence')) as temp:
            directory = Path(temp)
            script = directory/'worker.py'
            script.write_text("""import json,os,sys,time
from pathlib import Path
d=Path(sys.argv[1]);i=sys.argv[2]
started=time.monotonic_ns()
(d/(i+'.started')).write_text(str(os.getpid()))
deadline=time.monotonic()+12
while len(list(d.glob('*.started')))<4:
    if time.monotonic()>deadline: raise SystemExit(9)
    time.sleep(0.02)
seen=sorted(p.read_text() for p in d.glob('*.started'))
(d/(i+'.overlap')).write_text('\\n'.join(seen))
(d/(i+'.readings')).write_text(json.dumps([started,time.monotonic_ns()]))
""",encoding='utf-8')
            jobs=[dict(id=str(i),argv=[sys.executable,'-B',str(script),str(directory),str(i)],
                       stdout=directory/f'{i}.log') for i in range(4)]
            status = module.run_processes(ROOT,jobs)
            self.assertEqual(status['exit_codes'],{str(i):0 for i in range(4)})
            started_files=sorted(directory.glob('*.started'))
            self.assertEqual(len(started_files),4)
            pids={path.read_text() for path in started_files}
            self.assertEqual(len(pids),4)
            self.assertTrue(all(pid.isdigit() and int(pid)>0 for pid in pids))
            for i in range(4):
                observed=(directory/f'{i}.overlap').read_text().split()
                self.assertEqual(sorted(observed),sorted(pids),
                                 f'worker {i} did not observe all four workers alive')
            # The readings are recorded for the reviewer; they are not asserted
            # on, because that is exactly the clock dependence being removed.
            for i in range(4):
                first,last=json.loads((directory/f'{i}.readings').read_text())
                self.assertLessEqual(first,last)

    def test_ctrl_c_during_second_launch_preserves_first_worker_status(self):
        module = self.module()
        with tempfile.TemporaryDirectory(prefix='parallel-interrupt-test-',dir=resource_path(ROOT, 'docs/history/v5/evidence')) as temp:
            jobs=[dict(id=str(i),argv=['offline-fixture'],stdout=Path(temp)/f'{i}.log') for i in range(4)]
            with patch('subprocess.Popen',side_effect=[FinishedProcess(),KeyboardInterrupt()]):
                try:
                    status=module.run_processes(ROOT,jobs)
                except KeyboardInterrupt:
                    self.fail('launch cancellation escaped without returning worker status')
            self.assertTrue(status['interrupted'])
            self.assertEqual(status['exit_codes'],{'0':0,'1':None,'2':None,'3':None})

    def test_signal_between_process_creation_and_handle_registration_is_deferred(self):
        module=self.module();real_popen=module.subprocess.Popen;spawned=[]
        with tempfile.TemporaryDirectory(prefix='parallel-registration-test-',dir=resource_path(ROOT, 'docs/history/v5/evidence')) as temp:
            jobs=[dict(id=str(i),argv=[sys.executable,'-B','-c','import time;time.sleep(0.3)'],
                       stdout=Path(temp)/f'{i}.log') for i in range(4)]

            def create_then_signal(*args,**kwargs):
                process=real_popen(*args,**kwargs);spawned.append(process)
                signal.raise_signal(signal.SIGINT)
                return process

            try:
                with patch('subprocess.Popen',side_effect=create_then_signal):
                    status=module.run_processes(ROOT,jobs)
                self.assertTrue(status['interrupted'])
                self.assertEqual(status['exit_codes'],{'0':0,'1':None,'2':None,'3':None})
            finally:
                for process in spawned:process.wait()

    def populate(self,bundle,*,root=ROOT):
        originals={}
        for child in bundle['children']:
            plan=child['loaded_plan'];directory=resource_path(root, plan['run_directory'])
            (directory/'execution.claim').write_text(child['plan_sha256']+'\n',encoding='utf-8')
            (directory/'results').mkdir()
            receipts=[]
            for i,c in enumerate(plan['conditions']):
                row=dict(condition=c,run=evaluation.fw._empty_run(c,'not_run','offline fixture'),reference_observer=None)
                path=directory/'results'/f'{i:04}.json';evaluation.fw._write(path,row)
                originals[path]=path.read_bytes();receipts.append(row)
            summary=evaluation.summarize(plan,receipts,stopped='offline fixture')
            summary.update(plan_sha256=child['plan_sha256'],run_directory=str(directory))
            path=directory/'summary.json';evaluation.fw._write(path,summary);originals[path]=path.read_bytes()
        return originals

    def test_collection_preserves_all_child_receipt_bytes_and_source_lineage(self):
        with self.synthetic_prepared() as (root,module,master,_,bundle):
            originals=self.populate(bundle,root=root)
            receipts,lineage,issues=module.collect_receipts(root,master,bundle)
            self.assertEqual(len(receipts),24)
            self.assertEqual(len(lineage),24)
            self.assertTrue(all(row['source_receipt'] for row in lineage))
            self.assertEqual(sum(row['run']['state']=='not_run' for row in receipts),24)
            self.assertTrue(all(path.read_bytes()==raw for path,raw in originals.items()))
            self.assertTrue(issues)  # Original stopped reasons remain visible.

    def test_missing_consumed_worker_slot_is_unknown_then_later_slots_not_run(self):
        with self.synthetic_prepared() as (root,module,master,_,bundle):
            child=bundle['children'][0];directory=resource_path(root, child['loaded_plan']['run_directory'])
            (directory/'execution.claim').write_text(child['plan_sha256']+'\n',encoding='utf-8')
            (directory/'results').mkdir()
            for i,c in enumerate(child['loaded_plan']['conditions'][:2]):
                row=dict(condition=c,run=evaluation.fw._empty_run(c,'completed','offline fixture'),reference_observer=None)
                evaluation.fw._write(directory/'results'/f'{i:04}.json',row)
            receipts,lineage,issues=module.collect_receipts(root,master,bundle)
            by_id={r['condition']['condition_id']:r for r in receipts}
            conditions=child['loaded_plan']['conditions']
            self.assertEqual(by_id[conditions[2]['condition_id']]['run']['state'],'unknown')
            self.assertEqual(by_id[conditions[3]['condition_id']]['run']['state'],'not_run')
            self.assertEqual(len(receipts),24)
            self.assertTrue(issues)
            self.assertTrue(any(row['classification']=='unobserved-first-missing-slot' for row in lineage))

    def test_receipt_identity_mismatch_is_retained_as_unknown_and_original_file_untouched(self):
        with self.synthetic_prepared() as (root,module,master,_,bundle):
            child=bundle['children'][0];directory=resource_path(root, child['loaded_plan']['run_directory'])
            (directory/'execution.claim').write_text(child['plan_sha256']+'\n',encoding='utf-8')
            (directory/'results').mkdir();c=child['loaded_plan']['conditions'][0]
            wrong=dict(condition=c,run=evaluation.fw._empty_run(c,'completed','offline fixture'))
            wrong['run']['fingerprint']='f'*64
            path=directory/'results'/'0000.json';evaluation.fw._write(path,wrong);before=path.read_bytes()
            receipts,_,issues=module.collect_receipts(root,master,bundle)
            selected=next(r for r in receipts if r['condition']['condition_id']==c['condition_id'])
            self.assertEqual(selected['run']['state'],'unknown')
            self.assertFalse(selected['run']['legal_completion'])
            self.assertEqual(path.read_bytes(),before)
            self.assertTrue(issues)

    def test_consumed_child_refuses_bundle_before_any_new_worker_launch(self):
        with self.synthetic_prepared() as (root,module,master,identity,bundle):
            child=bundle['children'][0]
            (resource_path(root, child['loaded_plan']['run_directory'], 'execution.claim')).write_text(child['plan_sha256']+'\n',encoding='utf-8')
            with patch('subprocess.Popen',side_effect=AssertionError('unexpected live worker launch')):
                with self.assertRaisesRegex(ValueError,'consum|claim|started'):
                    module.execute_parallel(root,resource_path(root, master['run_directory'], 'plan.json'))
            self.assertFalse((resource_path(root, master['run_directory'], 'execution.claim')).exists())

    def test_parent_launch_error_still_saves_full_matrix_and_failure_report(self):
        with self.synthetic_prepared() as (root,module,master,_,bundle):
            with patch('subprocess.Popen',side_effect=RuntimeError('offline launch failure')):
                try:
                    result=module.execute_parallel(root,resource_path(root, master['run_directory'], 'plan.json'))
                except RuntimeError:
                    self.fail('parent consumed but did not save failure receipts')
            directory=resource_path(root, master['run_directory'])
            self.assertEqual(result,1)
            self.assertEqual(len(list((directory/'results').glob('*.json'))),24)
            summary=json.loads((directory/'summary.json').read_bytes())
            self.assertFalse(summary['execution_complete'])
            self.assertEqual(summary['not_run_conditions'],24)
            self.assertIn('RuntimeError',summary['stopped_reason'])
            lineage=json.loads((directory/'parallel-lineage.json').read_bytes())
            self.assertEqual(len(lineage['conditions']),24)
            self.assertTrue((directory/'cohort-summary.json').exists())

    def test_signal_after_claim_creation_before_ownership_registration_still_finalizes(self):
        with self.synthetic_prepared() as (root,module,master,_,bundle):
            directory=resource_path(root, master['run_directory']);claim=directory/'execution.claim';real_open=Path.open

            def open_then_signal(path,*args,**kwargs):
                stream=real_open(path,*args,**kwargs)
                if path==claim and args and args[0]=='x':
                    try:signal.raise_signal(signal.SIGINT)
                    except KeyboardInterrupt:
                        stream.close();raise
                return stream

            with patch.object(Path,'open',new=open_then_signal),patch('subprocess.Popen',side_effect=AssertionError('cancelled before launch')):
                try:
                    result=module.execute_parallel(root,directory/'plan.json')
                except KeyboardInterrupt:
                    self.fail('claim registration cancellation escaped without parent evidence')
            self.assertEqual(result,1)
            summary=json.loads((directory/'summary.json').read_bytes())
            self.assertEqual(summary['not_run_conditions'],24)
            self.assertIn('parent interrupted',summary['stopped_reason'])
            self.assertTrue((directory/'parallel-lineage.json').exists())

    def test_parent_aggregates_four_fake_children_into_original_cohort_report(self):
        with self.prepared() as (module,master,_,bundle):
            originals={}

            def finish_offline_child(argv,**kwargs):
                child=next(row for row in bundle['children'] if str(resource_path(ROOT, row['plan']))==argv[-1])
                plan=child['loaded_plan'];directory=resource_path(ROOT, plan['run_directory'])
                (directory/'execution.claim').write_text(child['plan_sha256']+'\n',encoding='utf-8')
                (directory/'results').mkdir();receipts=[]
                for i,c in enumerate(plan['conditions']):
                    row=dict(condition=c,run=evaluation.fw._empty_run(c,'completed','offline fixture'),reference_observer=None)
                    path=directory/'results'/f'{i:04}.json';evaluation.fw._write(path,row)
                    originals[path]=path.read_bytes();receipts.append(row)
                summary=evaluation.summarize(plan,receipts,stopped=None)
                summary.update(plan_sha256=child['plan_sha256'],run_directory=str(directory))
                path=directory/'summary.json';evaluation.fw._write(path,summary);originals[path]=path.read_bytes()
                return FinishedProcess()

            with patch('subprocess.Popen',side_effect=finish_offline_child):
                result=module.execute_parallel(ROOT,resource_path(ROOT, master['run_directory'], 'plan.json'))
            directory=resource_path(ROOT, master['run_directory'])
            self.assertEqual(result,0)
            self.assertEqual(len(list((directory/'results').glob('*.json'))),810)
            summary=json.loads((directory/'summary.json').read_bytes())
            self.assertTrue(summary['execution_complete'])
            self.assertEqual(summary['attempted_conditions'],810)
            self.assertEqual(summary['execution_mode'],'parallel-children')
            self.assertEqual(len(json.loads((directory/'parallel-lineage.json').read_bytes())['conditions']),810)
            report=json.loads((directory/'cohort-summary.json').read_bytes())
            self.assertEqual(report['overall']['planned_conditions'],810)
            self.assertTrue(all(path.read_bytes()==raw for path,raw in originals.items()))
            with self.assertRaisesRegex(ValueError,'consum|claim|started'):
                module.execute_parallel(ROOT,directory/'plan.json')


if __name__=='__main__':
    unittest.main()
