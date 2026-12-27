"""Native folder selection never registers a project or evaluates a pathname."""
import base64
import json
import subprocess
import threading

import pytest


class Process:
    returncode=0
    def __init__(self,value):self.value=value;self.killed=False
    def communicate(self,timeout):return json.dumps(self.value).encode(),b''
    def poll(self):return 0 if self.killed else None
    def terminate(self):self.killed=True
    def kill(self):self.killed=True
    def wait(self,timeout):return 0


def test_selected_folder_is_returned_without_execution_or_registration(tmp_path):
    from judge_ui.folder_picker import FolderPicker
    selected=tmp_path/'folder with $special characters';selected.mkdir();calls=[]
    def launch(argv,**kwargs):
        calls.append((argv,kwargs));return Process(dict(status='selected',path=str(selected)))
    picker=FolderPicker(launch=launch,platform='nt')
    assert picker.select()==dict(status='selected',path=str(selected))
    argv,options=calls[0]
    assert '-NoProfile' in argv and '-STA' in argv and '-EncodedCommand' in argv
    script=base64.b64decode(argv[-1]).decode('utf-16-le')
    assert str(selected) not in script
    assert not options.get('shell')
    picker.close()


def test_cancel_is_not_an_empty_project(tmp_path):
    from judge_ui.folder_picker import FolderPicker
    assert FolderPicker(launch=lambda *a,**k:Process(dict(status='cancelled')),platform='nt').select()==dict(status='cancelled')


@pytest.mark.parametrize('value',[{'status':'selected','path':'relative'}, {'status':'selected','path':123}, {'status':'cancelled','path':'ignored'}, {'status':'selected','path':'/definitely-missing-selected-folder'},['invalid']])
def test_untrusted_picker_result_is_rejected(value):
    from judge_ui.folder_picker import FolderPicker,FolderPickerError
    with pytest.raises(FolderPickerError):FolderPicker(launch=lambda *a,**k:Process(value),platform='nt').select()


def test_timeout_reaps_only_owned_picker():
    from judge_ui.folder_picker import FolderPicker,FolderPickerError
    class Delayed(Process):
        def communicate(self,timeout):raise subprocess.TimeoutExpired('owned picker',timeout)
    process=Delayed({});picker=FolderPicker(launch=lambda *a,**k:process,platform='nt')
    with pytest.raises(FolderPickerError):picker.select()
    assert process.killed


def test_repeated_selection_and_close_have_owned_lifetime(tmp_path):
    from judge_ui.folder_picker import FolderPicker,FolderPickerError
    entered=threading.Event();release=threading.Event();results=[]
    class Delayed(Process):
        def communicate(self,timeout):entered.set();release.wait(3);return super().communicate(timeout)
        def terminate(self):super().terminate();release.set()
    process=Delayed(dict(status='cancelled'));picker=FolderPicker(launch=lambda *a,**k:process,platform='nt')
    worker=threading.Thread(target=lambda:results.append(picker.select()));worker.start();assert entered.wait(2)
    with pytest.raises(FolderPickerError):picker.select()
    picker.close();worker.join(3);assert not worker.is_alive() and process.killed
    with pytest.raises(FolderPickerError):picker.select()


def test_new_project_chat_is_bound_and_summarised_without_a_model(tmp_path):
    from judge_ui.chat import ChatManager
    root=tmp_path/'project';root.mkdir()
    manager=ChatManager(tmp_path/'chats',project_state_root=tmp_path/'state',provider=lambda *a,**k:pytest.fail('No model call'))
    try:
        project=manager.register_project(str(root),allow_write=False)
        row=manager.create(project_id=project['id'])
        assert row['project_id']==project['id'] and row['project']['allow_write'] is False
        summary=manager.list_sessions()[0]
        assert summary['project_id']==project['id'] and summary['project_name']==project['display_name']
        assert row['turns']==[]
        manager.revoke_project(project['id'])
        count=len(manager.list_sessions())
        with pytest.raises((ValueError,PermissionError)):manager.create(project_id=project['id'])
        assert len(manager.list_sessions())==count
    finally:manager.close()


def test_browser_fallback_lists_directories_without_reading_files_or_grants(tmp_path):
    from judge_ui.folder_picker import browse_folders
    (tmp_path/'nested').mkdir();(tmp_path/'private.txt').write_text('not a directory')
    result=browse_folders(str(tmp_path))
    assert result['path']==str(tmp_path) and [r['name'] for r in result['folders']]==['nested']
    assert 'private.txt' not in json.dumps(result) and 'not a directory' not in json.dumps(result)
    assert browse_folders()['folders']
    with pytest.raises(ValueError):browse_folders('relative/path')
    with pytest.raises((ValueError,OSError)):browse_folders(str(tmp_path/'private.txt'))


def test_service_closes_admission_before_releasing_picker(tmp_path):
    from judge_ui.chat import ChatManager,ChatBusy
    from judge_ui.folder_picker import choose_folder
    manager=ChatManager(tmp_path/'chats',project_state_root=tmp_path/'state',provider=lambda *a,**k:pytest.fail('No model'))
    class Picker:
        def select(self):pytest.fail('Picker started during service close')
        def close(self):
            with pytest.raises(ChatBusy):choose_folder(manager)
    manager._folder_picker=Picker();manager.close()
