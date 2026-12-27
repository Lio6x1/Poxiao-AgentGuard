"""Authenticated host attachment intake and streamed original downloads.

The HTTP owner supplies an exactly Content-Length-framed binary stream; neither
this adapter nor storage allocates a request-sized buffer. Parsing/model pages
have independent resource limits, which never truncate a saved original.
"""
from contextlib import contextmanager
from pathlib import Path

from .chat_files import EXTENSIONS, safe_name
from .chat_images import _EXTENSIONS as IMAGE_EXTENSIONS, _safe_name as image_name
from .chat_office import MIMES, office_service


def attachment_kind(name):
    if type(name) is not str:raise ValueError('需要附件文件名。')
    extension=Path(name).suffix.lower()
    if extension in EXTENSIONS:safe_name(name);return 'text'
    if extension in IMAGE_EXTENSIONS:image_name(name);return 'image'
    if extension.removeprefix('.') in MIMES:
        from agentguard.agent.artifacts import safe_name as office_name
        office_name(name);return 'office'
    raise ValueError('支持UTF-8文本、PNG/JPEG/WebP/BMP图片和PDF/DOCX/XLSX办公材料。')


def upload_attachment(manager,sid,name,stream,*,expected_size):
    """Return the existing raw metadata shape for the filename's attachment type."""
    kind=attachment_kind(name)
    if type(expected_size) is not int or expected_size<1:raise ValueError('附件不能为空，需要准确的文件长度。')
    if kind=='office':return office_service(manager).upload(sid,name,stream,expected_size=expected_size)
    from .chat import ChatBusy
    with manager.condition:
        row=manager._load(sid)
        if (manager.closed or row.get('archived') or manager.active is not None
                or getattr(manager,'_office_uploading',False)):
            raise ChatBusy('请在空闲且未归档的会话中上传附件。')
        if kind=='image' and row.get('mode')!='deepseek':raise ValueError('请在DeepSeek对话中上传图片。')
        manager._office_uploading=True
        store=manager._image_store(sid) if kind=='image' else manager._workspace(sid)
    try:
        # Preserve close/cancellation semantics without holding the condition
        # over disk IO, UTF-8 validation, hashing or image decoding.
        class UploadStream:
            def read(self,size):
                if manager.closed:raise OSError('Attachment intake stopped.')
                return stream.read(min(size,65536))
        return store.upload_stream(name,UploadStream(),expected_size=expected_size)
    finally:
        with manager.condition:
            manager._office_uploading=False;manager.condition.notify_all()


@contextmanager
def download_attachment(manager,sid,kind,key):
    """Yield (metadata, pinned BinaryIO); the HTTP owner copies bounded chunks."""
    with manager.condition:
        manager._load(sid)
        if kind=='text':store=manager._workspace(sid)
        elif kind=='image':store=manager._image_store(sid)
        elif kind=='office':store=None
        else:raise ValueError('无效的附件类型。')
    if kind=='text':
        row=store.metadata(key)
        with store.open_download(key) as stream:
            yield dict(row,mime='application/octet-stream'),stream
    elif kind=='image':
        with store.open_original(key) as result:yield result
    else:
        with office_service(manager).open_download(sid,key) as result:yield result
