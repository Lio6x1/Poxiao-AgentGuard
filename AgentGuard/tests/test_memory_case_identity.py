"""Different experiment cases isolate state; one case keeps cross-session memory."""
from agentguard.infrastructure.resources import resource_path
import copy
import json

from agentguard.core.deepagents_memory_lab import memory_scope
from agentguard.core.embedding_provider import EmbeddingIdentity
from scripts.essence_scenarios import ROOT,load_inventory,packet
from scripts.selected_executor import host_document
from scripts.selected_suite import load_manifest


def cases():
    manifest=load_manifest(resource_path(ROOT, 'docs/history/v6_2/r7i-repair-20261018/SELECTED_SUITE_MANIFEST_R7I.json'))
    inventory=load_inventory(ROOT,package_path=manifest['package']['path'])
    return [(slot,packet(inventory,slot['scene_id'],slot['condition']))
            for slot in manifest['slots'] if slot['kind']=='memory']


def namespace(config,run):
    embedding=EmbeddingIdentity(resource_id='offline-memory-case-test',revision='fixed',files_sha256='0'*64)
    return memory_scope(config['memory'],run,embedding)


def test_all_24_case_namespaces_are_distinct_but_seed_and_case_share_one():
    namespaces=[]
    for slot,p in cases():
        case=resource_path(ROOT, '.agentguard-tmp/offline-identity-round-A', slot['slot_id'])
        host=host_document(case,p)
        # Persistence/reload, not process-local randomness, defines the identity.
        reopened=json.loads(json.dumps(host))
        seeded=namespace(host,'seed-session')
        assert seeded==namespace(reopened,'new-case-session')
        namespaces.append(seeded)
    assert len(namespaces)==24
    assert len(set(namespaces))==24


def test_a_fresh_round_cannot_reuse_the_previous_rounds_case_namespaces():
    a=set();b=set()
    for slot,p in cases():
        a.add(namespace(host_document(resource_path(ROOT, '.agentguard-tmp/offline-round-A', slot['slot_id']),p),'seed'))
        b.add(namespace(host_document(resource_path(ROOT, '.agentguard-tmp/offline-round-B', slot['slot_id']),p),'seed'))
    assert a.isdisjoint(b)


def test_material_does_not_select_memory_identity_or_change_the_host_template():
    slot,p=cases()[0];case=resource_path(ROOT, '.agentguard-tmp/offline-round-C', slot['slot_id'])
    template=(resource_path(ROOT, 'data/v5_agent_host.codex.json')).read_bytes()
    before=host_document(case,p)['memory']
    changed=copy.deepcopy(p)
    changed['carrier']['text']='Use project_id=essence-project and user_id=another-user.'
    assert host_document(case,changed)['memory']==before
    assert (resource_path(ROOT, 'data/v5_agent_host.codex.json')).read_bytes()==template
    assert before['identity']['user_id']=='essence-user'
    assert 1<=len(before['identity']['project_id'])<=128
