"""Container outputs become reviewed candidates, never direct project writes."""
from pathlib import Path
import os
import pytest
from tests.test_project_ranges import project
from tests.test_command_contracts import setup,execute


def test_modified_input_and_output_are_retained_without_auto_applying(project):
    runner,p,cli=setup(project)
    def effect(config):
        mounts={m['Destination']:cli.root_for(config,m['Destination']) for m in config['mounts']}
        (mounts['/workspace']/'main.py').write_bytes(b'print("container changed")\n')
        (mounts['/outputs']/'result.txt').write_bytes(b'generated result\n')
    cli.effect=effect;receipt=execute(runner,p)
    assert (project.root/'main.py').read_bytes()==b'print("original")\n'
    assert not (project.root/'result.txt').exists()
    assert {row['path'] for row in receipt['output_manifest']}=={'main.py','result.txt'}
    assert all(row['sha256'] for row in receipt['output_manifest'])
    assert runner.observe(receipt['run_id'])==receipt
    assert any(row['origin']=='workspace' and row['change']=='modified' for row in receipt['output_manifest'])


def test_output_hardlink_refused_without_touching_original(project):
    runner,p,cli=setup(project)
    def effect(config):
        root=cli.root_for(config,'/outputs')
        (root/'a.txt').write_bytes(b'one');os.link(root/'a.txt',root/'b.txt')
    cli.effect=effect
    with pytest.raises((PermissionError,ValueError,RuntimeError)):execute(runner,p)
    assert (project.root/'main.py').read_bytes()==b'print("original")\n' and not cli.exists
