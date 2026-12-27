"""Local Docker CLI transport with a clean environment and bounded pipes."""
import codecs
import os
import subprocess
import threading
import time


def run_docker(argv,*,config_dir,timeout,stop=None,emit=None,output_bytes=128*1024,truncate=False,binary=False):
    if type(argv) is not list or not argv or argv[0]!='docker' or any(type(a) is not str or '\x00' in a for a in argv):
        raise ValueError('Invalid Docker argv.')
    endpoint='npipe:////./pipe/docker_engine' if os.name=='nt' else 'unix:///var/run/docker.sock'
    env={k:v for k,v in os.environ.items() if k.upper() in {'PATH','SYSTEMROOT','WINDIR','TEMP','TMP'}}
    env['DOCKER_CONFIG']=str(config_dir)
    def check_stop():
        if stop is not None and stop.is_set():raise InterruptedError('Execution cancelled.')
    check_stop()
    process=subprocess.Popen(['docker','--host',endpoint,*argv[1:]],stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,shell=False,
        creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    outputs={name:bytearray() for name in ('stdout','stderr')};overflow={name:False for name in outputs}
    errors=[]
    def bounded(text,limit):
        raw=text.encode('utf-8');return raw[:limit].decode('utf-8',errors='ignore'),len(raw)>limit
    def drain(name,stream):
        decoder=codecs.getincrementaldecoder('utf-8')('replace');emitted=0
        def progress(text):
            nonlocal emitted
            text,clipped=bounded(text,max(0,output_bytes-emitted))
            if clipped:overflow[name]=True
            if emit is not None and text and not errors:
                try:emit(dict(phase='test_output',stream=name,text=text));emitted+=len(text.encode())
                except Exception as error:errors.append(error)
        try:
            while True:
                block=stream.read1(4096)
                if not block:break
                remaining=max(0,output_bytes-len(outputs[name]));part=block[:remaining];outputs[name].extend(part)
                if len(block)>remaining:overflow[name]=True
                if not binary:progress(decoder.decode(part,final=False))
            if not binary:progress(decoder.decode(b'',final=True))
        except Exception as error:errors.append(error)
    threads=[threading.Thread(target=drain,args=(n,getattr(process,n)),daemon=True) for n in outputs]
    for t in threads:t.start()
    deadline=time.monotonic()+timeout;interrupted=None
    try:
        while process.poll() is None:
            check_stop()
            if not truncate and any(overflow.values()):raise RuntimeError('Docker output limit exceeded.')
            if time.monotonic()>=deadline:raise TimeoutError('Docker command timed out.')
            time.sleep(.05)
    except (TimeoutError,InterruptedError) as error:interrupted=error
    finally:
        if process.poll() is None:process.kill()
        process.wait(timeout=5)
        for t in threads:t.join(timeout=5)
        process.stdout.close();process.stderr.close()
    if errors:raise RuntimeError('Docker pipe or progress capture failed.') from errors[0]
    if binary:
        if any(overflow.values()):raise RuntimeError('Docker binary archive limit exceeded.')
        if interrupted is not None:raise interrupted
        return dict(returncode=process.returncode,**{k:bytes(v) for k,v in outputs.items()})
    projected={}
    for k,v in outputs.items():
        projected[k],clipped=bounded(v.decode('utf-8',errors='replace'),output_bytes)
        overflow[k]=overflow[k] or clipped
    if not truncate and any(overflow.values()):raise RuntimeError('Docker output limit exceeded.')
    result=dict(returncode=process.returncode,**projected)
    if truncate:result['truncated']=overflow
    if interrupted is not None:
        interrupted.docker_output=dict(result,captured=True)
        raise interrupted
    return result
