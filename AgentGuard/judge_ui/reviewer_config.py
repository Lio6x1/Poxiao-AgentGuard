"""Explicit Reviewer selection, independent of the conversational Planner."""
from agentguard.infrastructure.resources import resource_path


def configuration(root, backend='deepseek'):
    if backend not in ('deepseek','jev'): raise ValueError('安全审核后端无效。')
    identifier='jev-reviewer' if backend=='jev' else 'agentguard-unified-v1'
    routes='agent-models-jev.json' if backend=='jev' else 'agent-models.example.json'
    return dict(model_routes_path=str(resource_path(root,'data/examples/'+routes)),
        capacity_profile='provider-v1',algorithm=dict(id=identifier,protocol='effects-compact',
            semantic_scope='global-v1',semantic_drift_action='confirm-v1',focus_uncertain=False,feedback_protocol='full-v1'))
