"""Trusted transaction input is bounded bytes, not shell text or a file path."""
import sys
import pytest
from agentguard.core.execution import BoundedCLI


def test_literal_input_is_written_and_eof_is_delivered():
    cli=BoundedCLI(sys.executable)
    raw=b'literal; $(not_a_shell)\n'+b'x'*60000
    result=cli.run(['-B','-c','import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())'],input_bytes=raw,timeout=4)
    assert result.state=='completed' and result.returncode==0 and result.stdout==raw


@pytest.mark.parametrize('value',['text',b'x'*65537],ids=['not-bytes','over-64k'])
def test_input_contract_rejects_nonbytes_or_oversized_data(value):
    with pytest.raises(ValueError):BoundedCLI(sys.executable).run(['--version'],input_bytes=value)


def test_child_that_never_reads_cannot_hold_input_writer_alive():
    result=BoundedCLI(sys.executable).run(['-B','-c','import time;time.sleep(60)'],input_bytes=b'x'*65536,timeout=.2)
    assert result.state=='unknown' and result.elapsed<4
