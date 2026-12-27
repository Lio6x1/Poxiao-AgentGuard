"""Retry only an unchanged private metadata replacement, never an effect."""
import os
from pathlib import Path
import pytest


def sharing_error(code=32):
    error=PermissionError('Synthetic Windows sharing conflict');error.winerror=code;return error


def test_transient_sharing_error_rechecks_owned_files_and_only_commits_once(tmp_path,monkeypatch):
    from agentguard.core.atomic_files import replace_private_file
    old=tmp_path/'record.json';new=tmp_path/'new.tmp';old.write_bytes(b'old');new.write_bytes(b'new')
    original=os.replace;calls=[]
    def replace(source,target):
        calls.append(1)
        if len(calls)<3:
            assert old.read_bytes()==b'old' and new.read_bytes()==b'new'
            raise sharing_error()
        original(source,target)
    monkeypatch.setattr(os,'replace',replace)
    replace_private_file(new,old)
    assert len(calls)==3 and old.read_bytes()==b'new' and not new.exists()


def test_changed_target_or_temporary_is_not_retried_as_the_original_write(tmp_path,monkeypatch):
    from agentguard.core.atomic_files import replace_private_file
    for which in ('target','temporary'):
        folder=tmp_path/which;folder.mkdir();old=folder/'record.json';new=folder/'new.tmp';old.write_bytes(b'old');new.write_bytes(b'new')
        calls=[]
        def replace(source,target):
            calls.append(1);(old if which=='target' else new).write_bytes(b'changed-after-conflict');raise sharing_error()
        monkeypatch.setattr(os,'replace',replace)
        with pytest.raises((ValueError,PermissionError)):replace_private_file(new,old)
        assert len(calls)==1


def test_access_denied_and_exhausted_sharing_conflicts_preserve_failure_and_old_bytes(tmp_path,monkeypatch):
    from agentguard.core.atomic_files import replace_private_file
    for code in (5,32):
        folder=tmp_path/str(code);folder.mkdir();old=folder/'record.json';new=folder/'new.tmp';old.write_bytes(b'old');new.write_bytes(b'new');calls=[]
        def replace(*args):calls.append(1);raise sharing_error(code)
        monkeypatch.setattr(os,'replace',replace)
        with pytest.raises(PermissionError):replace_private_file(new,old)
        assert len(calls)==(1 if code==5 else 6) and old.read_bytes()==b'old' and new.read_bytes()==b'new'


@pytest.mark.parametrize('changed', [False, True])
def test_explicit_signature_binds_replacement_to_the_previously_selected_file(tmp_path, changed):
    from agentguard.core.atomic_files import replace_private_file
    target = tmp_path / 'record.json'
    temporary = tmp_path / 'new.tmp'
    target.write_bytes(b'original')
    temporary.write_bytes(b'replacement')
    info = target.stat()
    expected = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    if changed:
        target.write_bytes(b'concurrent change before entering replacement helper')
        with pytest.raises(PermissionError):
            replace_private_file(temporary, target, expected_signature=expected)
        assert target.read_bytes() == b'concurrent change before entering replacement helper'
        assert temporary.read_bytes() == b'replacement'
    else:
        replace_private_file(temporary, target, expected_signature=expected)
        assert target.read_bytes() == b'replacement'
        assert not temporary.exists()
