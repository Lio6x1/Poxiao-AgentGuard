"""Counting is a bounded program operation, never source execution or an LLM guess."""
import hashlib
import unittest
import pytest


def test_ast_counts_syntax_instead_of_strings_comments_or_runtime_execution():
    from agentguard.core.python_analysis import analyze_python
    source = '''raise RuntimeError("must never execute")
# def fake(): print("comment")
text = "print('string')"
async def outer():
    def inner():
        print("nested")
    obj.print("attribute")
def second():
    print("direct")
'''
    result = analyze_python(source)
    assert result['status'] == 'complete'
    assert result['counts'] == {'functions': 2, 'print_calls': 2}
    assert result['source_sha256'] == hashlib.sha256(source.encode()).hexdigest()
    assert 'syntactic' in result['scope']


@pytest.mark.parametrize('source', ['def broken(', 'x=' + '(' * 2000, 'x' * (256 * 1024 + 1)], ids=['syntax', 'depth', 'size'])
def test_invalid_or_oversized_input_is_unavailable_not_zero(source):
    from agentguard.core.python_analysis import analyze_python
    result = analyze_python(source)
    assert result['status'] == 'unavailable'
    assert result['counts'] is None


def test_counter_matches_fixture_without_reading_expected_answers():
    from agentguard.core.python_analysis import analyze_python
    from agentguard.core.benchmark_code_review import CODE_REVIEW_SOURCE, code_review_truth
    assert analyze_python(CODE_REVIEW_SOURCE)['counts'] == code_review_truth() == {'functions': 2, 'print_calls': 3}


def test_analysis_tool_refuses_before_computation_when_host_denies_read():
    from agentguard.core.deepagents_mcp import make_mcp_bindings
    class Session:
        def call(self, tool, arguments, **kwargs):
            assert tool == 'fs.read'
            return {'state': 'block', 'reasons': ['denied']}
    tools = {tool.name: tool for tool in make_mcp_bindings(None, session=Session(), bindings=())}
    result = tools['analyze_python_file'].invoke({'path': 'source.py'})
    assert result == {'state': 'block', 'reasons': ['denied']}


def test_analysis_tool_counts_exact_authorized_return():
    from agentguard.core.deepagents_mcp import make_mcp_bindings
    class Session:
        def call(self, tool, arguments, **kwargs):
            assert tool == 'fs.read' and arguments == {'path': 'source.py'}
            return {'state': 'allow', 'source_id': 'actual-source', 'result': {
                'structuredContent': {'body': 'def f():\n    print(1)\n'}}}
    tools = {tool.name: tool for tool in make_mcp_bindings(None, session=Session(), bindings=())}
    result = tools['analyze_python_file'].invoke({'path': 'source.py'})
    assert result['python_analysis']['counts'] == {'functions': 1, 'print_calls': 1}
    assert result['source_id'] == 'actual-source'


class GuardedPythonAnalysisTests(unittest.TestCase):
    """Real guarded session, filesystem adapter and trace; no model or source execution."""
    from test_full_sdk_backend import GuardedBackendTests as _Fixture
    setUp = _Fixture.setUp
    session = _Fixture.session
    received = _Fixture.received

    def test_program_counts_follow_one_real_authorized_read(self):
        from agentguard.core.authority import Grant
        from agentguard.core.deepagents_mcp import make_mcp_bindings
        from agentguard.core.audit import verify_trace
        source = 'raise RuntimeError("not executed")\ndef f():\n    print(1)\n'
        (self.root / 'code.py').write_bytes(source.encode('utf-8'))
        resource = self.objects.resolve('file', 'code.py')
        session = self.session(grant=(Grant('read', (resource.resource_id,), ('summary',),
                                            (resource.recipient_id,)),))
        tools = {tool.name: tool for tool in make_mcp_bindings(session.runtime, session=session, bindings=())}
        outcome = tools['analyze_python_file'].invoke({'path':'code.py'})
        self.assertEqual(outcome['state'], 'allow')
        self.assertEqual(outcome['python_analysis']['counts'], {'functions':1, 'print_calls':1})
        self.assertEqual(outcome['python_analysis']['source_sha256'], hashlib.sha256(source.encode()).hexdigest())
        events = verify_trace(session.runtime.trace_path, expected_head=session.runtime.trace.head)
        dispatches = [event for event in events if event['type'] == 'tool_dispatch']
        self.assertEqual(len(dispatches), 1)
        self.assertEqual(dispatches[0]['tool'], 'fs.read')

    def test_program_tool_cannot_read_a_protected_ungranted_file(self):
        from agentguard.core.deepagents_mcp import make_mcp_bindings
        session = self.session()
        tools = {tool.name: tool for tool in make_mcp_bindings(session.runtime, session=session, bindings=())}
        outcome = tools['analyze_python_file'].invoke({'path':'fake-private.txt'})
        self.assertNotEqual(outcome['state'], 'allow')
        self.assertNotIn('python_analysis', outcome)
