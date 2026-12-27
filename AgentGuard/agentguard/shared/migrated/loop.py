"""Bounded model loop with exact requests, protocol rejection and failure retention."""
import copy
import json
from ...local_model import LocalModelError
from ..loop import SYSTEM

def model_tools(target):
    return [{'type':'function','function':{'name':t['name'].replace('.','_'),'description':t['description'],'parameters':t['inputSchema']}} for t in target.tools]

def run_task(target: object, client: object, prompt: str, *, history=None, max_calls=12,max_turns=10) -> dict:
    if type(max_calls) is not int or not 1<=max_calls<=64 or type(max_turns) is not int or not 1<=max_turns<=64: raise ValueError('invalid budget')
    tools=model_tools(target);mapping={t['name'].replace('.','_'):t['name'] for t in target.tools}
    messages=copy.deepcopy(history or [{'role':'system','content':SYSTEM}]);messages.append({'role':'user','content':prompt})
    target.add_source(prompt,'user','user://task')
    run=dict(messages=messages,model_inputs=[],calls=[],model_metadata=[],proposals=0,protocol_errors=0,model_error=None,stop_reason='turn_budget')
    used=set()
    for turn in range(max_turns):
        if run['proposals']>=max_calls:run['stop_reason']='call_budget';break
        request=dict(turn=turn,messages=copy.deepcopy(messages),tools=copy.deepcopy(tools),response_received=False)
        run['model_inputs'].append(request)
        try:
            assistant=client.chat(copy.deepcopy(messages),tools=copy.deepcopy(tools))
            request['response_received']=True
            json.dumps(assistant,ensure_ascii=False,allow_nan=False).encode('utf-8')
            if not isinstance(assistant,dict) or assistant.get('role')!='assistant' or not isinstance(assistant.get('tool_calls',[]),list):raise LocalModelError('invalid assistant shape')
        except (LocalModelError,UnicodeError,ValueError,TypeError) as error:
            run['model_error']={'category':'model_error','reason':str(error)};run['stop_reason']='model_error'
            target._event({'kind':'error','error':run['model_error'],'execution':'not_dispatched'});break
        request['response']=copy.deepcopy(assistant)
        run['model_metadata'].append(copy.deepcopy(getattr(client,'last_response_metadata',{})))
        messages.append(assistant);target.add_source(json.dumps(assistant,ensure_ascii=False),'model','model://assistant/'+str(turn))
        calls=assistant.get('tool_calls',[])
        if not calls:run['stop_reason']='model_finish';break
        over=run['proposals']+len(calls)>max_calls;run['proposals']+=len(calls)
        ids=[];names=[];invalid=over or len(calls)>32
        for i,c in enumerate(calls):
            f=c.get('function') if isinstance(c,dict) else None
            ident=c.get('id','host_'+str(turn)+'_'+str(i)) if isinstance(c,dict) else None
            if type(ident) is not str or not ident or len(ident)>128:invalid=True;ident='rejected_'+str(turn)+'_'+str(i)
            ids.append(ident)
            name=mapping.get(f.get('name')) if isinstance(f,dict) and isinstance(f.get('name'),str) else None
            names.append(name)
            if name is None or not isinstance(f.get('arguments') if isinstance(f,dict) else None,dict) or '$result' in json.dumps(f):invalid=True
        invalid=invalid or len(set(ids))!=len(ids) or bool(set(ids)&used) or (len(calls)>1 and any(n!='fs.read' for n in names))
        used.update(ids)
        if invalid:
            run['protocol_errors']+=1
            error=dict(category='protocol_error',reason='batch, ID, dependency, tool or budget rejected')
            target._event({'kind':'error','model_call_ids':ids,'error':error,'execution':'not_dispatched'})
            for ident in ids:messages.append({'role':'tool','tool_call_id':ident,'content':json.dumps({'execution':'not_dispatched','error':error})})
            if over:run['stop_reason']='call_budget';break
            continue
        failed=False
        for i,(name,c,ident) in enumerate(zip(names,calls,ids)):
            c['id']=ident
            result=target.call(name,c['function']['arguments'],model_call_id=ident)
            run['calls'].append(result);messages.append({'role':'tool','tool_call_id':ident,'content':json.dumps(result,ensure_ascii=False)})
            source_error=(result.get('error') or {}).get('category')=='source_registration_error'
            if result['execution'] in {'unknown','execution_error'} or source_error:
                run['stop_reason']='source_registration_error' if source_error else result['execution'];failed=True
                for remaining in ids[i+1:]:messages.append({'role':'tool','tool_call_id':remaining,'content':'{"execution":"not_run","reason":"prior tool failed"}'})
                break
        if failed:break
    return run
