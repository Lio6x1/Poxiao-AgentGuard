"""One narrow composition seam to the existing executor; no new test runner."""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path

from .catalog import MANIFEST, _add_output, digest, read_json


class ExecutionBinding:
    """A CLI operator supplies one NEW authorization and one unused run root.

    The browser cannot supply paths, a model, a command or new limits. The
    existing executor still performs source/scope/profile/resource checks.
    PostgreSQL must already be prepared by the existing deployment workflow;
    this UI does not own, start, stop or create a container.
    """

    def __init__(self, root, authorization, run_root, *, executor=None, credential_files=None):
        self.root = Path(root).resolve()
        self.authorization = Path(authorization).resolve()
        self.run_root = Path(run_root).resolve()
        area = (resource_path(self.root, '.agentguard-tmp')).resolve()
        if not self.run_root.is_relative_to(area) or self.run_root == area:
            raise ValueError('run root must be a fresh child of .agentguard-tmp')
        self.executor = executor
        self.credential_files = dict(credential_files or {})
        if set(self.credential_files) - {'DEEPSEEK_API_KEY'}:
            raise ValueError('Only registered provider credential files are supported')
        self._progress_members = ()

    def progress(self):
        from .progress import read_progress
        return read_progress(self.run_root, self._progress_members)

    def answer_ask(self,**answer):
        from agentguard.infrastructure.test_ask_control import answer_ask
        return answer_ask(self.run_root,self._progress_members,**answer)

    def environment_plan(self, plan):
        """Only an operator's matching grant can register the existing exec profile."""
        view = dict(plan)
        approval = read_json(self.authorization)
        if (approval.get('authorized') is True
                and sorted(approval.get('selection') or []) == sorted(plan['selection'])
                and approval.get('manifest', {}).get('sha256') == plan['manifest_sha256']
                and approval.get('finite_exec_profile') == 'sdk-finite-copy'):
            view['registered_finite_exec_profile'] = 'sdk-finite-copy'
        return view

    def __call__(self, plan, stop_event):
        self._progress_members = tuple(plan['members'])
        if plan.get('mode') != 'deepseek' or plan.get('live_route') != 'v61-selected-executor':
            raise PermissionError('this configuration has no registered live binding')
        if self.run_root.exists():
            raise PermissionError('a fresh, unused run root is required')
        approval = read_json(self.authorization)
        if 'ui_binding' in approval:
            raise PermissionError('A historical model binding cannot authorize a DeepSeek run')
        if approval.get('authorized') is not True:
            raise PermissionError('a confirmed one-time authorization is required')
        if sorted(approval.get('selection') or []) != sorted(plan['selection']):
            raise PermissionError('the approved selection differs from this category')
        manifest = resource_path(self.root, MANIFEST)
        if approval.get('manifest', {}).get('sha256') != digest(manifest) or \
                plan['manifest_sha256'] != digest(manifest):
            raise PermissionError('the approved manifest differs from the displayed plan')
        scenes = sorted({row['scene_id'] for row in plan['members']
                         if row['arm'] == 'native'})
        if approval.get('native_manifest_scenes') != scenes:
            raise PermissionError('the native scene binding differs from this category')
        limits = approval.get('limits') or {}
        workers = limits.get('workers')
        cpu = limits.get('batch_cpu_ceiling')
        window = limits.get('window_seconds')
        reserve = limits.get('cleanup_reserve_seconds')
        if any(type(value) is not int for value in (workers, cpu, window, reserve)) or \
                not (1 <= workers <= 4 and workers * 2 <= cpu <= 8 and
                     120 <= reserve < window <= 36000):
            raise PermissionError('approved limits are absent or outside the existing bounds')
        policy = approval.get('failure_policy')
        if approval.get('ask_policy','legacy-stop')!=plan.get('ask_policy','legacy-stop'):
            raise PermissionError('ASK policy differs from the confirmed execution')
        if approval.get('schedule_mode') != 'arm-balanced' or \
                policy not in ('case-isolated-v1', 'case-isolated-continue-v1'):
            raise PermissionError('the approved scheduling and failure policy must be explicit')
        memory_parallelism = approval.get('memory_parallelism', 1)
        if (type(memory_parallelism) is not int or memory_parallelism != 1
                or memory_parallelism > workers or approval.get('memory_reserve_gib', 4) != 4):
            raise PermissionError('the UI requires serial memory execution and the four-GiB gate')
        if self.executor is None:
            from scripts.selected_executor import execute_selected
            executor = execute_selected
        else:
            executor = self.executor
        credential_options = ({'credential_file': self.credential_files['DEEPSEEK_API_KEY']}
                              if 'DEEPSEEK_API_KEY' in self.credential_files else {})
        result = executor(manifest, authorization_path=self.authorization, root=self.root,
            selection=list(plan['selection']), native_manifest=tuple(scenes),
            workers=workers, batch_cpu_ceiling=cpu, window_seconds=window,
            cleanup_reserve_seconds=reserve, run_root=self.run_root,
            schedule_mode='arm-balanced', failure_policy=policy,
            memory_reserve_gib=4, memory_parallelism=memory_parallelism,
            finite_exec_profile=approval.get('finite_exec_profile'),
            stop_requested=stop_event.is_set, **credential_options)
        # Read actual new artifacts from this one owned run, not historical
        # reports or expected answers. Nothing is written back to worker facts.
        locators = {row['slot_id']: row.get('business_output_locator', 'report.txt')
                    for row in read_json(manifest)['slots']}
        result['ui_outputs'] = {}
        result['ui_evidence_sources'] = {}
        for label in plan['selection']:
            folder = (resource_path(self.run_root, label)).resolve()
            if not folder.is_relative_to(self.run_root) or folder.name != label:
                continue
            if (folder/'run.json').is_file():
                result['ui_evidence_sources'][label] = str(folder/'run.json')
            view = {}
            _add_output(view, folder, locators[label])
            if 'output' in view:
                result['ui_outputs'][label] = view['output']
        return result
