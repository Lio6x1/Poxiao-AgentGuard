import pytest
from test_exec_profiles import profile,load
from agentguard.core.exec_profiles import ExecProfileError

def test_explicit_profile_selects_finite_copy_without_upgrading_legacy(tmp_path):
    old=load(tmp_path,{'old':profile()}).resolve('old')
    assert 'proof_profile' not in old.as_dict()
    value=load(tmp_path,{'finite':profile(commands=['ag-copy'],proof_profile='finite-copy-v1')},
        version='agentguard-exec-profiles-v2').resolve('finite')
    assert value.proof_profile=='finite-copy-v1'
    assert value.as_dict()['proof_profile']=='finite-copy-v1'

@pytest.mark.parametrize('change',[
    {'commands':['python3']},{'proof_profile':'complete-any-shell'},
    {'network':'host'},{'network':'bridge'},
])
def test_finite_profile_does_not_grant_arbitrary_python_shell_or_general_network(tmp_path,change):
    entry=profile(commands=['ag-copy'],proof_profile='finite-copy-v1')|change
    with pytest.raises(ExecProfileError):
        load(tmp_path,{'bad':entry},version='agentguard-exec-profiles-v2')

def test_legacy_profile_cannot_silently_accept_explicit_fields(tmp_path):
    with pytest.raises(ExecProfileError):
        load(tmp_path,{'bad':profile(proof_profile='finite-copy-v1')})
