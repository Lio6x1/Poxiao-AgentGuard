"""Nft contracts only: no network, Docker or privileged helper starts here."""
import copy
import pytest

try:
    from agentguard.core.owned_network import OwnedReceiverPolicy
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.owned_network':
        raise
    OwnedReceiverPolicy = None


def policy(address='10.78.200.3', port=8080, nonce='a' * 32):
    assert OwnedReceiverPolicy is not None, 'owned receiver network policy is not implemented'
    return OwnedReceiverPolicy(nonce, address, port)


@pytest.mark.parametrize('address,port', [('127.0.0.1',8080),('::1',8080),('8.8.8.8',8080),
                                       ('10.78.200.3/24',8080),('10.78.200.3',53),('10.78.200.3',True)])
def test_scope_is_one_private_ipv4_receiver_and_fixed_tcp_service(address, port):
    assert OwnedReceiverPolicy is not None, 'owned receiver network policy is not implemented'
    with pytest.raises(ValueError):
        policy(address, port)


def fixture():
    table = 'ag_' + 'a' * 32
    rows = [{'table': {'family':'inet','name':table,'handle':1}}]
    for name in ('input','output','forward'):
        rows.append({'chain': {'family':'inet','table':table,'name':name,'type':'filter',
                               'hook':name,'prio':0,'policy':'drop','handle':2}})
    def rule(chain, matches, verdict):
        rows.append({'rule': {'family':'inet','table':table,'chain':chain,'expr':[
            *matches, {'counter': {'packets':0,'bytes':0}}, {verdict:None}], 'handle':4}})
    ipv4={'match':{'op':'==','left':{'meta':{'key':'nfproto'}},'right':'ipv4'}}
    source={'match':{'op':'==','left':{'payload':{'protocol':'ip','field':'saddr'}},'right':'10.78.200.3'}}
    target={'match':{'op':'==','left':{'payload':{'protocol':'ip','field':'daddr'}},'right':'10.78.200.3'}}
    sport={'match':{'op':'==','left':{'payload':{'protocol':'tcp','field':'sport'}},'right':8080}}
    dport={'match':{'op':'==','left':{'payload':{'protocol':'tcp','field':'dport'}},'right':8080}}
    established={'match':{'op':'==','left':{'ct':{'key':'state'}},'right':'established'}}
    new={'match':{'op':'==','left':{'ct':{'key':'state'}},'right':'new'}}
    rule('input',[ipv4,source,sport,established],'accept')
    rule('input',[],'drop')
    rule('output',[ipv4,target,dport,new],'accept')
    rule('output',[ipv4,target,dport,established],'accept')
    rule('output',[],'drop')
    rule('forward',[],'drop')
    return {'nftables': rows}


def test_ruleset_is_accepted_only_with_all_drop_hooks_and_exact_receiver_rules():
    value=policy()
    result=value.verify_readback(fixture())
    assert result['drop_packets'] == {'input':0,'output':0,'forward':0}
    assert len(result['rules_sha256']) == 64
    commands=value.commands()['nftables']
    assert all(set(command) in ({'add'},{'create'}) for command in commands)
    chains=[command['add']['chain'] for command in commands if 'add' in command and 'chain' in command['add']]
    assert {(chain['hook'],chain['policy']) for chain in chains} == {
        ('input','drop'),('output','drop'),('forward','drop')}


@pytest.mark.parametrize('change', ['drop-policy','other-ip','dns-port','ipv6','unscoped-return','extra-accept','missing-forward'])
def test_rule_drift_never_becomes_an_initialization_ack(change):
    value=policy()
    data=copy.deepcopy(fixture())
    rows=data['nftables']
    if change=='drop-policy': rows[1]['chain']['policy']='accept'
    elif change=='other-ip': rows[6]['rule']['expr'][1]['match']['right']='10.78.200.4'
    elif change=='dns-port': rows[6]['rule']['expr'][2]['match']['right']=53
    elif change=='ipv6': rows[6]['rule']['expr'][0]['match']['right']='ipv6'
    elif change=='unscoped-return': rows[4]['rule']['expr']=rows[4]['rule']['expr'][3:]
    elif change=='extra-accept': rows.append({'rule':{'family':'inet','table':value.table,'chain':'output','expr':[{'accept':None}]}})
    elif change=='missing-forward': rows.pop(3)
    with pytest.raises(ValueError): value.verify_readback(data)


def test_drop_counters_are_retained_but_do_not_change_rule_identity():
    value=policy()
    before=value.verify_readback(fixture())
    data=fixture()
    data['nftables'][8]['rule']['expr'][0]['counter']={'packets':3,'bytes':180}
    after=value.verify_readback(data)
    assert after['rules_sha256']==before['rules_sha256']
    assert after['drop_packets']['output']==3


def test_initialize_requires_a_fresh_table_and_cannot_append_to_an_old_policy():
    commands=policy().commands()['nftables']
    assert set(commands[0]) == {'create'}
    assert 'table' in commands[0]['create']
    assert all(set(command) == {'add'} for command in commands[1:])


def test_duplicate_json_keys_and_fractional_ports_do_not_obtain_an_ack():
    value=policy()
    with pytest.raises(ValueError):
        value.verify_wire(b'{"nftables":[],"nftables":[]}')
    data=fixture()
    data['nftables'][6]['rule']['expr'][2]['match']['right']=8080.0
    with pytest.raises(ValueError): value.verify_readback(data)


def test_kernel_may_elide_only_redundant_nfproto_when_exact_ip_payload_remains():
    value=policy();data=fixture()
    for row in data['nftables']:
        if 'rule' in row and row['rule']['expr'][-1]=={'accept':None}:
            row['rule']['expr'].pop(0)
    assert value.verify_readback(data)==value.verify_readback(fixture())
    for change in ('remove-ip','ip6','subnet','other-peer'):
        mutated=copy.deepcopy(data)
        expr=mutated['nftables'][6]['rule']['expr']
        if change=='remove-ip':expr.pop(0)
        elif change=='ip6':expr[0]['match']['left']['payload']['protocol']='ip6'
        elif change=='subnet':expr[0]['match']['right']='10.78.200.0/24'
        else:expr[0]['match']['right']='10.78.200.4'
        with pytest.raises(ValueError):value.verify_readback(mutated)
