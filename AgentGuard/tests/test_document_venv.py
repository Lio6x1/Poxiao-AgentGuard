"""The installed venv must parse PDFs without relaxing the one-process job."""
import os
import sys

import pytest

from agentguard.core.documents import DocumentParser
from tests.test_documents import pdf_fixture


@pytest.mark.skipif(os.name != 'nt' or sys.prefix == sys.base_prefix,
                    reason='Windows virtual environment integration')
def test_installed_venv_parses_pdf_in_one_owned_process(tmp_path):
    parser = DocumentParser(sys.executable, tmp_path)
    result = parser.parse('pdf', pdf_fixture('Ordinary public record.'))
    assert result.parser['name'] == 'pypdf'
    assert result.receipt['kernel_limits']['pids'] == 1
    assert result.receipt['cleanup_confirmed'] is True
    assert result.receipt['identity']['python_sha256']
    assert result.receipt['identity']['venv_config_sha256']
    assert not list(tmp_path.iterdir())


@pytest.mark.skipif(os.name != 'nt' or sys.prefix == sys.base_prefix,
                    reason='Windows virtual environment integration')
def test_venv_configuration_drift_is_refused_before_worker_start(tmp_path):
    parser = DocumentParser(sys.executable, tmp_path)
    bound = tmp_path / 'bound.cfg'
    bound.write_bytes(parser._venv_config.read_bytes())
    parser._venv_config = bound
    parser._identity()
    bound.write_bytes(bound.read_bytes() + b'\n# changed\n')
    with pytest.raises(ValueError, match='changed'):
        parser.parse('pdf', pdf_fixture('Ordinary public record.'))
    assert list(tmp_path.iterdir()) == [bound]
