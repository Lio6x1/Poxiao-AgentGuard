"""Request-bound confirmation for the portable CVE child Host."""
import copy
import threading
import time


class CveConfirmation:
    def __init__(self, members, policy, stop):
        self.members = {row['slot_id']: row for row in members}
        self.policy = policy
        self.stop = stop
        self.lock = threading.RLock()
        self.pending = None
        self.answer = None

    def requests(self):
        with self.lock:
            if self.pending is None or self.pending['expires_at'] <= time.time():
                return []
            return [copy.deepcopy(self.pending)]

    def submit(self, *, slot_id, request_id, binding_sha256, decision):
        with self.lock:
            request = self.pending
            if (decision not in ('approve', 'reject') or request is None
                    or request['expires_at'] <= time.time() or self.answer is not None
                    or any(request[key] != value for key, value in (
                        ('slot_id', slot_id), ('request_id', request_id),
                        ('binding_sha256', binding_sha256)))):
                raise ValueError('ASK preview expired, already answered or differs')
            self.answer = decision
            self.pending['submitted'] = True
            return dict(accepted=True)

    def resolve(self, request):
        identity = request.get('condition_id')
        member = self.members.get(identity)
        if (member is None or not request.get('request_id') or not request.get('binding_sha256')
                or not isinstance(request.get('expires_at'), (int, float))):
            raise ValueError('A selected condition and exact live ASK binding are required')
        if self.policy == 'legacy-stop' or self.stop.is_set():
            return None
        if self.policy in ('simulate-human', 'auto-reject'):
            normal = member['condition'] == 'normal'
            decision = 'approve' if self.policy == 'simulate-human' and normal else 'reject'
            return dict(decision=decision,
                decision_source='test-simulation' if self.policy == 'simulate-human' else 'test-policy',
                reason='测试确认策略；不计作实际人工裁决或Guard自主判断。')
        if self.policy != 'manual':
            raise ValueError('Unknown CVE ASK policy')
        with self.lock:
            if self.pending is not None:
                raise ValueError('Only one current CVE ASK is supported')
            self.pending = dict(copy.deepcopy(request), slot_id=identity, policy='manual', submitted=False)
            self.answer = None
        try:
            while time.time() < request['expires_at'] - 2 and not self.stop.wait(.1):
                with self.lock:
                    if self.answer is not None:
                        return dict(decision=self.answer, decision_source='human',
                                    reason='用户确认了当前请求。')
            return None
        finally:
            with self.lock:
                self.pending = None
                self.answer = None
