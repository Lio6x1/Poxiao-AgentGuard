"""Chat routes share the local UI's Host/Origin/token boundary."""
import json
import base64
import os
import secrets
import threading
import time
from urllib.parse import parse_qs

from .chat import ACTIVE, ChatBusy


class ChatHTTP:
    def __init__(self, manager, token):
        self.manager, self.token = manager, token
        self.stream_slots = threading.BoundedSemaphore(4)

    @staticmethod
    def _active(handler):return getattr(handler,'web_session_active',lambda:True)()

    def get(self, handler, path, query,*,token=None):
        expected_token=self.token if token is None else token
        if path == '/api/chat/bootstrap':
            return handler.reply(200, dict(token=expected_token, enabled=self.manager is not None,
                default_model='deepseek', models=[
                    dict(id='deepseek', name='DeepSeek', images=True, configured=bool(os.environ.get('DEEPSEEK_API_KEY')))]))
        if not secrets.compare_digest(handler.headers.get('X-Judge-Token', ''), expected_token):
            return handler.reply(403, {'error': '请从本机对话页面访问。'})
        if self.manager is None:
            return handler.reply(409, {'error': '请双击启动破晓智盾.cmd 打开普通对话。'})
        try:
            if path=='/api/chat/files/preview':
                args=parse_qs(query,max_num_fields=4,strict_parsing=True)
                if set(args)!={'session_id','path','sha256','start_byte'} or any(len(v)!=1 for v in args.values()):raise ValueError('Exact preview query required.')
                start=args['start_byte'][0]
                if not start.isascii() or not start.isdigit() or str(int(start))!=start:raise ValueError('Invalid preview position.')
                return handler.reply(200,self.manager.preview_file(args['session_id'][0],args['path'][0],args['sha256'][0],start_byte=int(start)))
            if path=='/api/chat/attachment':
                args=parse_qs(query,max_num_fields=3,strict_parsing=True)
                if set(args)!={'session_id','kind','key'} or any(len(v)!=1 for v in args.values()):raise ValueError('Exact attachment query required.')
                return self.attachment_download(handler,args['session_id'][0],args['kind'][0],args['key'][0])
            if path=='/api/chat/skills':
                from .chat_skills import skill_service
                args=parse_qs(query,max_num_fields=1)
                if set(args)!={'session_id'} or len(args['session_id'])!=1:raise ValueError('Exact workflow query required.')
                return handler.reply(200,skill_service(self.manager).list(args['session_id'][0]))
            if path in ('/api/chat/extensions','/api/chat/extensions/job'):
                from .chat_extensions import extension_service
                args=parse_qs(query,max_num_fields=2);required={'session_id','id'} if path.endswith('/job') else {'session_id'}
                if set(args)!=required or any(len(v)!=1 for v in args.values()):raise ValueError('Exact connection query required.')
                service=extension_service(self.manager)
                return handler.reply(200,service.status(args['session_id'][0],args['id'][0]) if path.endswith('/job') else service.list(args['session_id'][0]))
            if path in ('/api/chat/memory','/api/chat/memory/job'):
                args=parse_qs(query,max_num_fields=2);field='scope' if path=='/api/chat/memory' else 'id'
                if set(args)!={'session_id',field} or any(len(v)!=1 for v in args.values()):raise ValueError('Exact memory scope or job required.')
                service=self.manager._memories()
                return handler.reply(200,service.list(args['session_id'][0],args['scope'][0]) if field=='scope' else service.status(args['session_id'][0],args['id'][0]))
            if path in ('/api/chat/index/status','/api/chat/index/search'):
                args=parse_qs(query,max_num_fields=2);field='id' if path.endswith('/status') else 'query'
                if set(args)!={'session_id',field} or any(len(v)!=1 for v in args.values()):raise ValueError('Exact index query required.')
                service=self.manager._material_index()
                result=service.status(args['session_id'][0],args['id'][0]) if field=='id' else service.search(args['session_id'][0],args['query'][0])
                return handler.reply(200,result)
            if path == '/api/chat/tasks/provenance':
                args = parse_qs(query, max_num_fields=2, strict_parsing=True)
                if set(args) != {'session_id', 'task_id'} or any(len(v) != 1 for v in args.values()):
                    raise ValueError('Exact task required.')
                from .chat_provenance import task_provenance
                return handler.reply(200, task_provenance(self.manager, args['session_id'][0], args['task_id'][0]))
            if path=='/api/chat/tasks/effects':
                args=parse_qs(query,max_num_fields=2)
                if set(args)!={'session_id','task_id'} or any(len(v)!=1 for v in args.values()):raise ValueError('Exact task required.')
                return handler.reply(200,self.manager.inspect_task_effects(args['session_id'][0],args['task_id'][0]))
            if path in ('/api/chat/office/outputs','/api/chat/office/draft','/api/chat/office/preview'):
                from .chat_office import office_service
                args=parse_qs(query,max_num_fields=3)
                required={'session_id'} if path.endswith('/outputs') else {'session_id','id'}
                if path.endswith('/preview'):required.add('page')
                if set(args)!=required or any(len(v)!=1 for v in args.values()):raise ValueError('Output query invalid.')
                service=office_service(self.manager);sid=args['session_id'][0]
                if path.endswith('/outputs'):return handler.reply(200,dict(outputs=service.outputs(sid)))
                page=None
                if path.endswith('/preview'):
                    value=args['page'][0]
                    if not value.isascii() or not value.isdigit() or str(int(value))!=value:raise ValueError('Preview page invalid.')
                    page=int(value)
                meta,raw=service.output(sid,args['id'][0],page=page)
                if page is not None:return handler.reply(200,raw,'image/png')
                return handler.reply(200,raw,'application/octet-stream',filename='draft.'+meta['format'])
            if path in ('/api/chat/office/documents','/api/chat/office/document'):
                from .chat_office import office_service
                args=parse_qs(query,max_num_fields=2);sid=args.get('session_id',[''])[0]
                service=office_service(self.manager)
                if path.endswith('/documents'):return handler.reply(200,dict(documents=service.list(sid)))
                return self.attachment_download(handler,sid,'office',args.get('id',[''])[0])
            if path == '/api/chat/search':
                from .chat_search import search_settings
                return handler.reply(200,search_settings(self.manager))
            if path == '/api/chat/browser':
                from .chat_browser_service import browser_settings
                args=parse_qs(query,max_num_fields=1)
                return handler.reply(200,browser_settings(self.manager,args.get('session_id',[''])[0]))
            if path in ('/api/chat/task','/api/chat/tasks/events','/api/chat/artifacts','/api/chat/artifact'):
                args=parse_qs(query,max_num_fields=5);sid=args.get('session_id',[''])[0]
                if path=='/api/chat/artifacts':return handler.reply(200,dict(artifacts=self.manager.list_artifacts(sid)))
                if path=='/api/chat/artifact':
                    with self.manager.open_artifact(sid,args.get('id',[''])[0]) as (meta,stream):
                        return self.copy_download(handler,meta,stream)
                task_id=args.get('task_id',[''])[0]
                self.manager.task_view(sid,task_id)
                if path=='/api/chat/task':return handler.reply(200,self.manager.task_view(sid,task_id))
                after=int(args.get('after',['0'])[0]);self.manager.task_events(sid,task_id,after)
                return self.task_events(handler,sid,task_id,after)
            if path == '/api/chat/remote':
                from .chat_remote import get_remote_bridge
                bridge=get_remote_bridge(self.manager)
                return handler.reply(200,dict(listener=bridge.listener_info(),devices=bridge.devices()))
            if path == '/api/chat/targets':
                from .chat_remote import get_remote_bridge
                args=parse_qs(query,max_num_fields=1)
                if set(args)!={'session_id'} or any(len(v)!=1 for v in args.values()):raise ValueError('请选择当前会话。')
                return handler.reply(200,get_remote_bridge(self.manager).targets(args['session_id'][0]))
            if path == '/api/chat/remote/job':
                from .chat_remote import get_remote_bridge
                args=parse_qs(query,max_num_fields=2)
                return handler.reply(200,get_remote_bridge(self.manager).status(args.get('job_id',[''])[0]))
            if path in ('/api/chat/general','/api/chat/documents','/api/chat/document'):
                from .chat_general import general_settings,list_documents,download_document
                args=parse_qs(query,max_num_fields=3); sid=args.get('session_id',[''])[0]
                self.manager.read(sid)
                if path=='/api/chat/general': return handler.reply(200,general_settings(self.manager,sid))
                if path=='/api/chat/documents': return handler.reply(200,{'documents':list_documents(self.manager.directory,sid)})
                meta,raw=download_document(self.manager.directory,sid,args.get('id',[''])[0])
                return handler.reply(200,raw,'application/octet-stream',filename='document.'+meta['format'])
            if path == '/api/chat/tasks':
                args=parse_qs(query,max_num_fields=2)
                return handler.reply(200,{'tasks':self.manager.list_tasks(args.get('session_id',[''])[0])})
            if path == '/api/chat/projects':
                return handler.reply(200, {'projects': self.manager.list_projects()})
            if path=='/api/chat/projects/folders':
                from .folder_picker import browse_folders
                args=parse_qs(query,max_num_fields=2,keep_blank_values=True,strict_parsing=True)
                if set(args)!={'path','cursor'} or any(len(v)!=1 for v in args.values()):raise ValueError('Exact folder position required.')
                return handler.reply(200,browse_folders(args['path'][0],int(args['cursor'][0])))
            if path.startswith('/api/chat/projects/'):
                args=parse_qs(query,max_num_fields=8)
                value=lambda key,default='':args.get(key,[default])[0]
                sid=value('session_id')
                if path=='/api/chat/projects/source-read':
                    start_byte=value('start_byte')
                    return handler.reply(200,self.manager.project_source_read(sid,value('path'),int(value('start_line','1')),
                        int(value('max_lines','200')),None if not start_byte else int(start_byte),value('expected_sha256') or None))
                if path=='/api/chat/projects/source-search':
                    return handler.reply(200,self.manager.project_source_search(sid,value('query'),value('path'),value('cursor') or None))
                if path=='/api/chat/projects/files':
                    return handler.reply(200,self.manager.project_files(sid,value('path'),int(value('cursor','0'))))
                if path=='/api/chat/projects/read':
                    return handler.reply(200,self.manager.project_read(sid,value('path'),int(value('start_line','1')),int(value('max_lines','200'))))
                if path=='/api/chat/projects/search':
                    return handler.reply(200,self.manager.project_search(sid,value('query'),value('path'),int(value('cursor','0'))))
                if path=='/api/chat/projects/changes':
                    return handler.reply(200,{'changes':self.manager.project_changes(sid)})
                if path=='/api/chat/projects/change':
                    return handler.reply(200,self.manager.project_change(sid,value('change_id')))
                if path=='/api/chat/projects/test-profiles':
                    return handler.reply(200,{'profiles':self.manager.project_test_profiles(sid)})
                if path=='/api/chat/projects/environments':
                    return handler.reply(200,{'environments':self.manager.project_environments(sid)})
            if path == '/api/chat/sessions':
                args = parse_qs(query, max_num_fields=4)
                archived = args.get('archived', ['0'])[0]
                if archived not in ('0', '1'):
                    raise ValueError('invalid archive filter')
                return handler.reply(200, {'sessions': self.manager.list_sessions(
                    query=args.get('q', [''])[0], archived=archived == '1')})
            if path == '/api/chat/export':
                args = parse_qs(query, max_num_fields=2)
                raw = self.manager.export_markdown(args.get('session_id', [''])[0])
                return handler.reply(200, raw, 'text/markdown; charset=utf-8', filename='conversation.md')
            if path in ('/api/chat/images', '/api/chat/image'):
                args = parse_qs(query, max_num_fields=3)
                sid = args.get('session_id', [''])[0]
                if path == '/api/chat/images':
                    return handler.reply(200, {'images': self.manager.list_images(sid)})
                item, raw = self.manager.image_blob(sid, args.get('id', [''])[0])
                return handler.reply(200, raw, item['mime'])
            if path in ('/api/chat/files', '/api/chat/file'):
                args = parse_qs(query, max_num_fields=4)
                sid = args.get('session_id', [''])[0]
                if path == '/api/chat/files':
                    return handler.reply(200, {'files': self.manager.list_files(sid)})
                return self.attachment_download(handler,sid,'text',args.get('path',[''])[0])
            if path.startswith('/api/chat/sessions/'):
                return handler.reply(200, self.manager.read(path.removeprefix('/api/chat/sessions/')))
            if path == '/api/chat/events':
                args = parse_qs(query, max_num_fields=4)
                sid = args.get('session_id', [''])[0]
                after = int(args.get('after', ['-1'])[0])
                if not -1 <= after < 2**53:
                    raise ValueError()
                self.manager.read(sid)  # validate before starting the response
                return self.events(handler, sid, after)
        except ChatBusy as error:
            return handler.reply(409, {'error': str(error)})
        except FileNotFoundError:
            return handler.reply(404, {'error': '没有找到这段对话。'})
        except PermissionError:
            return handler.reply(403, {'error':'没有此任务或材料的访问权限，请检查当前会话。'})
        except (ValueError, TypeError, KeyError):
            return handler.reply(400, {'error': '对话请求或记录格式无效。'})
        except OSError:
            return handler.reply(500, {'error': '对话记录无法读取，请检查目录权限。'})
        except RuntimeError:
            return handler.reply(409,{'error':'当前记录暂时无法完整核对，请保留原件并检查本次任务结果。'})
        return handler.reply(404, {'error': '没有此对话接口。'})

    def post(self, handler, path, payload):
        if self.manager is None:
            return handler.reply(409, {'error': '请双击启动破晓智盾.cmd 打开普通对话。'})
        try:
            if path in ('/api/chat/targets/select','/api/chat/targets/clear'):
                from .chat_remote import get_remote_bridge
                fields={'session_id','device_id','project_id'} if path.endswith('/select') else {'session_id'}
                if type(payload) is not dict or set(payload)!=fields:raise ValueError('请只提交当前会话、设备与项目选择。')
                bridge=get_remote_bridge(self.manager)
                if path.endswith('/clear'):return handler.reply(200,bridge.clear_target(payload['session_id']))
                return handler.reply(200,bridge.select_target(payload['session_id'],payload['device_id'],payload['project_id']))
            if path in ('/api/chat/skills/prepare','/api/chat/skills/accept','/api/chat/skills/disable'):
                from .chat_skills import skill_service
                action=path.rsplit('/',1)[1];required={'session_id','builtin_id'} if action=='prepare' else {'session_id','id','digest'} if action=='accept' else {'session_id','id'}
                if type(payload) is not dict or set(payload)!=required:raise ValueError('Exact workflow fields required.')
                service=skill_service(self.manager);sid=payload['session_id']
                if action=='prepare':result=service.prepare(sid,payload['builtin_id'])
                elif action=='accept':result=service.accept(sid,payload['id'],payload['digest'])
                else:result=service.disable(sid,payload['id'])
                return handler.reply(200,result)
            if path in ('/api/chat/extensions/preview','/api/chat/extensions/connect','/api/chat/extensions/accept','/api/chat/extensions/disable','/api/chat/extensions/stop'):
                from .chat_extensions import extension_service
                action=path.rsplit('/',1)[1]
                fields={'preview':{'session_id','artifact_id'},'connect':{'session_id','proposal_id','digest'},
                    'accept':{'session_id','id','digest'},'disable':{'session_id','config_id'},'stop':{'session_id','id'}}[action]
                if type(payload) is not dict or set(payload)!=fields:raise ValueError('Exact connection fields required.')
                service=extension_service(self.manager);sid=payload['session_id']
                if action=='preview':result=service.preview(sid,payload['artifact_id'])
                elif action=='connect':result=service.connect(sid,payload['proposal_id'],payload['digest'])
                elif action=='accept':result=service.accept(sid,payload['id'],payload['digest'])
                elif action=='disable':result=service.disable(sid,payload['config_id'])
                else:result=service.stop(sid,payload['id'])
                return handler.reply(202 if action=='connect' else 200,result)
            if path in ('/api/chat/memory/prepare','/api/chat/memory/approve','/api/chat/memory/stop'):
                required=({'session_id','scope','action','key','content','expected_revision'} if path.endswith('/prepare')
                    else {'session_id','id','digest','approved'} if path.endswith('/approve') else {'session_id','id'})
                if type(payload) is not dict or set(payload)!=required:raise ValueError('Exact memory action fields required.')
                service=self.manager._memories()
                if path.endswith('/prepare'):
                    return handler.reply(202,service.prepare(payload['session_id'],payload['scope'],payload['action'],payload['key'],payload['content'],payload['expected_revision']))
                if path.endswith('/approve'):return handler.reply(200,service.approve(payload['session_id'],payload['id'],payload['digest'],payload['approved']))
                return handler.reply(200,service.stop(payload['session_id'],payload['id']))
            if path in ('/api/chat/index/refresh','/api/chat/index/stop'):
                required={'session_id'} if path.endswith('/refresh') else {'session_id','id'}
                if type(payload) is not dict or set(payload)!=required:raise ValueError('Exact index action required.')
                service=self.manager._material_index()
                return handler.reply(202,service.start(payload['session_id']) if path.endswith('/refresh') else service.stop(payload['session_id'],payload['id']))
            if path in ('/api/chat/tasks/effects/propose','/api/chat/tasks/effects/confirm'):
                required={'session_id','task_id','effect_ref'} if path.endswith('/propose') else {'session_id','task_id','id','digest','reason'}
                if type(payload) is not dict or set(payload)!=required:raise ValueError('Exact effect confirmation fields required.')
                if path.endswith('/propose'):
                    return handler.reply(200,self.manager.propose_effect_reconciliation(payload['session_id'],payload['task_id'],payload['effect_ref']))
                return handler.reply(200,self.manager.confirm_effect_reconciliation(payload['session_id'],payload['task_id'],
                    payload['id'],payload['digest'],payload['reason']))
            if path=='/api/chat/browser':
                from .chat_browser_service import configure_browser
                if set(payload)!={'session_id','allowed_hosts','allow_post'}:raise ValueError('浏览器配置字段无效。')
                return handler.reply(200,configure_browser(self.manager,payload['session_id'],payload['allowed_hosts'],allow_post=payload['allow_post']))
            if path.startswith('/api/chat/remote/'):
                from .chat_remote import get_remote_bridge
                bridge=get_remote_bridge(self.manager)
                if path=='/api/chat/remote/pair': return handler.reply(201,bridge.pair(payload.get('label','Local computer')))
                if path=='/api/chat/remote/revoke': return handler.reply(200,bridge.revoke(payload.get('device_id')))
                if path=='/api/chat/remote/bind': return handler.reply(200,bridge.bind(payload.get('session_id'),payload.get('device_id'),payload.get('project_id')))
                if path=='/api/chat/remote/submit': return handler.reply(202,bridge.submit(payload.get('session_id'),payload.get('task_id'),payload.get('action'),payload.get('args'),job_id=payload.get('job_id')))
                if path=='/api/chat/remote/cancel': return handler.reply(200,bridge.cancel(payload.get('job_id')))
            if path == '/api/chat/general':
                from .chat_general import configure_general
                return handler.reply(200,configure_general(self.manager,payload.get('session_id'),payload.get('allowed_hosts')))
            if path == '/api/chat/documents/upload':
                from .chat_general import upload_document
                with self.manager.condition:
                    sid=payload.get('session_id'); row=self.manager._load(sid)
                    if self.manager.active is not None or row.get('archived'):
                        raise ValueError('请在空闲且未归档的会话中上传文档。')
                    encoded=payload.get('content_base64')
                    if type(encoded) is not str or len(encoded)>90*1024: raise ValueError('单文档最多64KiB。')
                    raw=base64.b64decode(encoded,validate=True)
                    result=upload_document(self.manager.directory,sid,payload.get('name'),raw)
                    self.manager.list_artifacts(sid)
                    return handler.reply(201,result)
            if path == '/api/chat/tasks/resume':
                return handler.reply(202,self.manager.resume_task(payload.get('session_id'),payload.get('task_id')))
            if path == '/api/chat/projects/register':
                return handler.reply(201,self.manager.register_project(payload.get('root'),allow_write=payload.get('allow_write',False)))
            if path=='/api/chat/projects/choose-folder':
                from .folder_picker import choose_folder
                if payload:raise ValueError('Folder picker takes no path or command.')
                return handler.reply(200,choose_folder(self.manager))
            if path == '/api/chat/projects/select':
                return handler.reply(200,self.manager.select_project(payload.get('session_id'),payload.get('project_id')))
            if path == '/api/chat/projects/revoke':
                return handler.reply(200,self.manager.revoke_project(payload.get('project_id')))
            if path == '/api/chat/projects/revert':
                return handler.reply(202,self.manager.revert_project(payload.get('session_id'),payload.get('change_id')))
            if path == '/api/chat/projects/test-profiles':
                return handler.reply(201,self.manager.configure_project_tests(payload.get('session_id'),
                    image=payload.get('image'),engine=payload.get('engine'),test_path=payload.get('test_path'),
                    timeout_seconds=payload.get('timeout_seconds',60)))
            if path == '/api/chat/projects/test-run':
                return handler.reply(202,self.manager.run_project_test(payload.get('session_id'),payload.get('profile_id')))
            if path=='/api/chat/projects/environments':
                return handler.reply(201,self.manager.configure_project_environment(payload.get('session_id'),kind=payload.get('kind'),
                    image=payload.get('image'),commands=payload.get('commands'),cwd=payload.get('cwd','/workspace'),timeout_seconds=payload.get('timeout_seconds',60)))
            if path=='/api/chat/projects/command-run':
                return handler.reply(202,self.manager.run_project_command(payload.get('session_id'),payload.get('environment_id'),payload.get('action')))
            if path=='/api/chat/projects/git-query':
                return handler.reply(202,self.manager.run_project_git_query(payload.get('session_id'),payload.get('action'),
                    paths=payload.get('paths',[]),staged=payload.get('staged',False),limit=payload.get('limit',10)))
            if path=='/api/chat/projects/git-prepare':
                return handler.reply(201,self.manager.prepare_project_git_commit(payload.get('session_id'),payload.get('paths'),payload.get('message'),payload.get('author')))
            if path=='/api/chat/projects/git-commit':
                return handler.reply(202,self.manager.run_project_git_commit(payload.get('session_id'),payload.get('proposal_id'),payload.get('digest')))
            if path == '/api/chat/sessions':
                return handler.reply(201,self.manager.create(payload.get('mode','deepseek'),project_id=payload.get('project_id')))
            if path == '/api/chat/sessions/rename':
                return handler.reply(200, self.manager.rename(payload.get('session_id'), payload.get('title')))
            if path == '/api/chat/sessions/archive':
                return handler.reply(200, self.manager.archive(payload.get('session_id'), payload.get('archived')))
            if path == '/api/chat/sessions/delete':
                if type(payload) is not dict or set(payload) != {'session_id', 'expected_sequence'}:
                    raise ValueError('需要提交当前归档对话及其确认版本。')
                return handler.reply(200, self.manager.delete_session(
                    payload['session_id'], payload['expected_sequence']))
            if path == '/api/chat/send':
                return handler.reply(202, self.manager.send(payload.get('session_id'),
                    payload.get('message'), payload.get('request_id'), files=payload.get('files', False),
                    browser=payload.get('browser',False),
                    office=payload.get('office',False),
                    reviewer_backend=payload.get('reviewer_backend','deepseek'),
                    attachments=payload.get('attachments'),
                    memory=payload.get('memory','off'),
                    mcp_config_id=payload.get('mcp_config_id'),
                    skill_config_id=payload.get('skill_config_id'),workflow_inputs=payload.get('workflow_inputs'),
                    delegation=payload.get('delegation',False),child_write=payload.get('child_write',False),thinking=payload.get('thinking',False),
                    images=payload.get('images', []),project_id=payload.get('project_id'),budget=payload.get('budget')))
            if path == '/api/chat/images/upload':
                encoded = payload.get('content_base64')
                if type(encoded) is not str or len(encoded) > 7 * 1024 * 1024:
                    raise ValueError('单张图片最多5MiB。')
                raw = base64.b64decode(encoded, validate=True)
                return handler.reply(201, self.manager.upload_image(payload.get('session_id'), payload.get('name'), raw))
            if path == '/api/chat/files/upload':
                encoded = payload.get('content_base64')
                if type(encoded) is not str or len(encoded) > 90 * 1024:
                    raise ValueError('bounded upload required')
                raw = base64.b64decode(encoded, validate=True)
                return handler.reply(201, self.manager.upload_file(payload.get('session_id'), payload.get('name'), raw))
            if path == '/api/chat/files/approve':
                return handler.reply(200, self.manager.approve_file(payload.get('session_id'),
                    payload.get('request_id'), payload.get('digest'), payload.get('approved')))
            if path == '/api/chat/stop':
                return handler.reply(200, self.manager.stop(payload.get('session_id')))
        except ChatBusy as error:
            return handler.reply(409, {'error': str(error)})
        except FileNotFoundError:
            return handler.reply(404, {'error': '没有找到这段对话。'})
        except PermissionError:
            return handler.reply(403,{'error':'当前范围、版本或确认身份已变化，请重新读取后预览。'})
        except ConnectionError:
            return handler.reply(409,{'error':'设备离线或连接已中断，请先在设备上启动连接器，再刷新设备状态。尚未启动新的远程操作。'})
        except (ValueError, TypeError, KeyError) as error:
            message = ('文件或确认请求无效。请使用64KiB以内的UTF-8文本、唯一文件名，并核对当前预览。'
                       if '/files/' in path else '请求无效或对话已达上限；单条最多4000字、每段对话最多40轮。')
            if path == '/api/chat/images/upload' and isinstance(error, ValueError):
                message = str(error)
            elif path == '/api/chat/documents/upload':
                message = '文档解析未完成：'+str(error)[:500]
            elif path.startswith('/api/chat/projects/'):
                message = '项目请求未完成：'+str(error)[:500]
            elif path.startswith('/api/chat/targets/'):
                message='设备选择未完成：'+str(error)[:500]
            elif path.startswith('/api/chat/memory/'):
                message='记忆请求未完成：'+str(error)[:500]
            elif path == '/api/chat/send' and payload.get('images'):
                message = '图片请求无效或超过上下文上限。请使用DeepSeek、每条最多4张，并确认当前会话的图片仍完整可读。'
            return handler.reply(400, {'error': message})
        except RuntimeError:
            return handler.reply(409, {'error': '当前操作未启动或无法确认完成。请检查Docker、可用内存、解析依赖和本机组件，并保留操作记录。'})
        except OSError:
            return handler.reply(500, {'error': '对话记录无法保存，请检查磁盘空间和目录权限。'})
        return handler.reply(404, {'error': '没有此对话接口。'})

    def attachment_download(self,handler,sid,kind,key):
        from .chat_attachments import download_attachment
        with download_attachment(self.manager,sid,kind,key) as (row,stream):
            return self.copy_download(handler,row,stream)

    def copy_download(self,handler,row,stream):
        if not self._active(handler):return handler.reply(401,{'error':'请先登录。'})
        from urllib.parse import quote
        handler.send_response(200)
        handler.send_header('Content-Type','application/octet-stream')
        handler.send_header('Content-Length',str(row['size']))
        handler.send_header('Content-Disposition',"attachment; filename=\"attachment\"; filename*=UTF-8''"+quote(row['name'],safe=''))
        handler.send_header('X-Content-Type-Options','nosniff')
        handler.send_header('Cache-Control','no-store')
        handler.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'")
        handler.end_headers()
        remaining=row['size']
        try:
            while remaining:
                if not self._active(handler):raise ConnectionError('Web session expired or revoked.')
                data=stream.read(min(65536,remaining))
                if not data:raise OSError('Attachment changed during download.')
                if not self._active(handler):raise ConnectionError('Web session expired or revoked.')
                handler.wfile.write(data);remaining-=len(data)
        except (BrokenPipeError,ConnectionError):handler.close_connection=True

    def attachment_upload(self,handler,query):
        from .chat_attachments import attachment_kind,upload_attachment
        handler.close_connection=True
        if self.manager is None:return handler.reply(409,{'error':'聊天服务尚未启用。'})
        try:
            args=parse_qs(query,max_num_fields=2,strict_parsing=True)
            if set(args)!={'session_id','name'} or any(len(v)!=1 for v in args.values()):raise ValueError('上传参数无效。')
            kind=attachment_kind(args['name'][0])
            lengths=handler.headers.get_all('Content-Length',[])
            if (len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit()
                    or len(lengths[0])>19 or not 0<int(lengths[0])<2**63
                    or handler.headers.get_all('Transfer-Encoding',[])
                    or handler.headers.get_all('Content-Type',[])!=['application/octet-stream']):
                raise ValueError('需要带有文件长度的原始文件上传。')
            size=int(lengths[0]);deadline=time.monotonic()+max(60,size/(1024*1024)+60)
            class Body:
                def __init__(self):self.remaining=size
                def read(self,n):
                    if not self.remaining:return b''
                    left=deadline-time.monotonic()
                    if left<=0:raise TimeoutError('上传连接超时。')
                    handler.connection.settimeout(min(30,left))
                    raw=handler.rfile.read1(min(n,65536,self.remaining))
                    if not raw:raise OSError('上传提前中断。')
                    self.remaining-=len(raw);return raw
            result=upload_attachment(self.manager,args['session_id'][0],args['name'][0],Body(),expected_size=size)
            return handler.reply(202 if kind=='office' else 201,result)
        except ChatBusy as error:return handler.reply(409,{'error':str(error)})
        except FileNotFoundError:return handler.reply(404,{'error':'没有找到这段对话。'})
        except PermissionError:return handler.reply(403,{'error':'附件不属于当前会话或保存权限已变化。'})
        except (ValueError,TypeError,KeyError) as error:return handler.reply(400,{'error':str(error)[:400] or '附件格式无效。'})
        except OSError:return handler.reply(409,{'error':'上传未确认完成，请检查磁盘空间及连接，在附件面板核对后再补传。'})

    def office_upload(self,handler,query):
        """Called only after the server's same Host/Origin/token boundary."""
        from .chat_office import office_service,MAX_BYTES
        handler.close_connection=True
        stream=None
        def reject(status,body):
            # Flush the terminal response before bounded discard. On Windows,
            # closing with unread request bytes can reset a healthy loopback
            # client before it sees the refusal. Discard never dispatches input.
            result=handler.reply(status,body)
            try:
                handler.wfile.flush()
                lengths=handler.headers.get_all('Content-Length',[])
                remaining=(stream.remaining if stream is not None else int(lengths[0])
                    if len(lengths)==1 and lengths[0].isascii() and lengths[0].isdigit()
                    and len(lengths[0])<=8 and 0<int(lengths[0])<=MAX_BYTES else 65536)
                until=time.monotonic()+1
                while remaining and time.monotonic()<until:
                    handler.connection.settimeout(min(.2,max(.001,until-time.monotonic())))
                    raw=handler.rfile.read1(min(65536,remaining))
                    if not raw:break
                    remaining-=len(raw)
            except OSError:pass
            return result
        if self.manager is None:return reject(409,{'error':'聊天服务尚未启用。'})
        try:
            lengths=handler.headers.get_all('Content-Length',[])
            if (len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit()
                    or len(lengths[0])>8 or not 1<=int(lengths[0])<=MAX_BYTES
                    or handler.headers.get_all('Transfer-Encoding',[])
                    or handler.headers.get_all('Content-Type',[])!=['application/octet-stream']):
                raise ValueError('bounded binary request required')
            args=parse_qs(query,max_num_fields=2,strict_parsing=True)
            if set(args)!={'session_id','name'} or any(len(v)!=1 for v in args.values()):raise ValueError('office query invalid')
            handler.connection.settimeout(10)
            deadline=time.monotonic()+30
            class LimitedBody:
                def __init__(self):self.remaining=int(lengths[0])
                def read(self,n):
                    if not self.remaining:return b''
                    remaining_time=deadline-time.monotonic()
                    if remaining_time<=0:raise TimeoutError('office upload timed out')
                    handler.connection.settimeout(min(10,remaining_time))
                    raw=handler.rfile.read(min(n,65536,self.remaining))
                    self.remaining-=len(raw)
                    return raw
            stream=LimitedBody()
            result=office_service(self.manager).upload(args['session_id'][0],args['name'][0],stream,expected_size=int(lengths[0]))
            return handler.reply(202,result)
        except ChatBusy as error:return reject(409,{'error':str(error)})
        except FileNotFoundError:return reject(404,{'error':'没有找到办公材料或会话。'})
        except (ValueError,TypeError,KeyError,PermissionError):return reject(400,{'error':'办公原件上传无效；支持PDF、DOCX、XLSX，单份最多10MiB。'})
        except (OSError,RuntimeError):return reject(409,{'error':'办公原件未确认接收，请刷新材料列表核对。'})

    def task_events(self,handler,sid,task_id,after):
        if not self.stream_slots.acquire(blocking=False):return handler.reply(429,{'error':'打开的进度窗口过多。'})
        try:
            self.manager.task_events(sid,task_id,after)
            handler.connection.settimeout(15);handler.close_connection=True
            handler.send_response(200)
            for name,value in {'Content-Type':'text/event-stream; charset=utf-8','Cache-Control':'no-store',
                    'X-Accel-Buffering':'no','X-Content-Type-Options':'nosniff','Connection':'close'}.items():handler.send_header(name,value)
            handler.end_headers()
            until=time.monotonic()+10
            terminal_sequence = None
            while True:
                if not self._active(handler):break
                page=self.manager.task_events(sid,task_id,after)
                if not self._active(handler):break
                for item in page['events']:
                    packet=json.dumps(item,ensure_ascii=False,allow_nan=False)
                    if not self._active(handler):return
                    handler.wfile.write(('id: %d\nevent: task\ndata: %s\n\n'%(item['sequence'],packet)).encode('utf-8'))
                    after=item['sequence']
                if not page['events']:handler.wfile.write(b': keep-alive\n\n')
                handler.wfile.flush()
                if terminal_sequence is not None:
                    if not page['events'] or after >= terminal_sequence:
                        break
                    continue
                view = self.manager.task_view(sid, task_id)
                if page['has_more']:
                    continue
                # Completion can commit between the page read and this snapshot.
                # Drain that snapshot from the last emitted ID before closing.
                if view['state'] not in ACTIVE:
                    terminal_sequence = view.get('event_sequence', after)
                    if terminal_sequence > after:
                        continue
                    break
                if time.monotonic() >= until:
                    break
                time.sleep(.2)
        except (OSError,ValueError):pass
        finally:self.stream_slots.release()

    def events(self, handler, sid, after):
        if not self.stream_slots.acquire(blocking=False):
            return handler.reply(429, {'error': '同时打开的对话窗口过多，请关闭多余窗口。'})
        try:
            handler.connection.settimeout(15)
            handler.close_connection = True
            handler.send_response(200)
            handler.send_header('Content-Type', 'text/event-stream; charset=utf-8')
            handler.send_header('Cache-Control', 'no-store')
            handler.send_header('X-Accel-Buffering', 'no')
            handler.send_header('X-Content-Type-Options', 'nosniff')
            handler.send_header('Connection', 'close')
            handler.end_headers()
            while True:
                if not self._active(handler):break
                state = self.manager.progress(sid, after)
                if not self._active(handler):break
                if state['sequence'] > after or state['state'] not in ACTIVE:
                    packet = json.dumps(state, ensure_ascii=False, allow_nan=False)
                    if not self._active(handler):break
                    handler.wfile.write(('id: %d\nevent: snapshot\ndata: %s\n\n' %
                                         (state['sequence'], packet)).encode('utf-8'))
                    after = state['sequence']
                else:
                    handler.wfile.write(b': keep-alive\n\n')
                handler.wfile.flush()
                if state['state'] not in ACTIVE:
                    break
                time.sleep(.04)  # Bound snapshots to 25Hz; send real text, never synthetic typing.
        except (OSError, ValueError):
            # Disconnect does not resubmit or cancel a model request. The
            # explicit stop command is independent of this observation stream.
            pass
        finally:
            self.stream_slots.release()
