"""Bounded raster attachments kept outside the text-tool workspace."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import unicodedata
import warnings

from .chat_files import Workspace, check_path, copy_upload, publish_upload, remove_upload


IMAGE_BYTES = 5 * 1024 * 1024
# Decoder capacity only. Larger originals remain available unchanged; they are
# never handed to Pillow's potentially eager header/metadata parser.
IMAGE_DECODE_BYTES = 64 * 1024 * 1024
IMAGE_PIXELS = 16_000_000
SESSION_BYTES = 40 * 1024 * 1024
SESSION_IMAGES = 20
METADATA_BYTES = 4096
_FIELDS = {'id', 'name', 'mime', 'width', 'height', 'size', 'sha256'}
_EXTENSIONS = {'.png', '.jpg', '.jpeg', '.webp', '.bmp'}
_ID = re.compile(r'img-[0-9a-f]{24}')
# Multiple manager/store instances in one server must share the same quota gate.
_STORE_LOCK = threading.RLock()


class ImageResourceLimit(ValueError):
    """Original may be retained without claiming it was decoded or previewed."""
    def __init__(self, code, *, mime='application/octet-stream', width=None, height=None):
        super().__init__(code);self.code=code;self.mime=mime;self.width=width;self.height=height


def _safe_name(value):
    reserved = {'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$',
                *(f'COM{i}' for i in '123456789¹²³'),
                *(f'LPT{i}' for i in '123456789¹²³')}
    if (type(value) is not str or not 1 <= len(value) <= 100
            or value != value.strip() or unicodedata.normalize('NFC', value) != value
            or value.startswith('.') or value.endswith('.')
            or re.search(r'[<>:"/\\|?*\x00-\x1f\x7f]', value)
            or value.split('.')[0].rstrip().upper() in reserved
            or Path(value).suffix.lower() not in _EXTENSIONS):
        raise ValueError('请使用不超过100字的PNG、JPEG、WebP或BMP文件名，不能包含路径或系统保留名称。')
    return value


def _image_id(value):
    if type(value) is not str or not _ID.fullmatch(value):
        raise ValueError('无效的图片编号，只可读取本会话上传的图片。')
    return value


def _pillow():
    try:
        from PIL import Image, ImageOps
    except ImportError:
        raise ValueError('图片功能需要安装Pillow，请按图片功能依赖说明安装后重试。') from None
    return Image, ImageOps


def _decode(raw, *, normalize=False):
    Image, ImageOps = _pillow()
    def reader():
        if type(raw) is bytes:return BytesIO(raw)
        raw.seek(0);return raw
    def complete_png():
        if type(raw) is bytes:return raw.endswith(b'\x00\x00\x00\x00IEND\xaeB\x60\x82')
        position=raw.tell()
        try:
            raw.seek(0,os.SEEK_END)
            if raw.tell()<12:return False
            raw.seek(-12,os.SEEK_END);return raw.read(12)==b'\x00\x00\x00\x00IEND\xaeB\x60\x82'
        finally:raw.seek(position)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(reader()) as source:
                fmt, width, height = source.format, *source.size
                if fmt not in {'PNG', 'JPEG', 'WEBP', 'BMP'}:
                    raise ValueError('只支持PNG、JPEG、WebP或BMP静态图片。')
                # Pillow verifies preceding chunks but stops before IEND's CRC.
                # Require the complete, zero-length end chunk including its CRC.
                if fmt == 'PNG' and not complete_png():
                    raise ValueError('PNG图片结束块不完整或校验失败，请重新导出图片。')
                if not 0 < width * height <= IMAGE_PIXELS:
                    raise ImageResourceLimit('image_pixel_resource_limit',
                        mime={'PNG':'image/png','JPEG':'image/jpeg','WEBP':'image/webp','BMP':'image/bmp'}[fmt],
                        width=width,height=height)
                if getattr(source, 'n_frames', 1) != 1 or getattr(source, 'is_animated', False):
                    raise ValueError('暂不支持动画或多帧图片，请上传单张截图。')
                source.verify()
            with Image.open(reader()) as source:
                source.load()
                if not normalize:
                    return fmt, source.size
                oriented = ImageOps.exif_transpose(source)
                try:
                    mode = 'RGBA' if ('A' in oriented.getbands()
                                     or 'transparency' in oriented.info) else 'RGB'
                    converted = oriented.convert(mode)
                    try:
                        # A fresh pixel image carries no EXIF, ICC, text or other
                        # caller-controlled metadata into the canonical payload.
                        clean = Image.frombytes(mode, converted.size, converted.tobytes())
                    finally:
                        converted.close()
                finally:
                    oriented.close()
            return fmt, clean
    except (Image.DecompressionBombError,Image.DecompressionBombWarning):
        raise ImageResourceLimit('image_pixel_resource_limit') from None
    except ValueError:
        raise
    except Exception:
        raise ValueError('图片无法完整解码，请选择未损坏的静态图片。') from None


def _canonical(raw):
    if type(raw) is bytes and not raw:
        raise ValueError('图片不能为空。')
    fmt, clean = _decode(raw, normalize=True)
    try:
        output = BytesIO()
        encoding = 'JPEG' if fmt == 'JPEG' else 'PNG'
        options = {'quality': 95} if encoding == 'JPEG' else {}
        clean.thumbnail((2048,2048))
        clean.save(output, format=encoding, **options);body=output.getvalue()
        while len(body)>IMAGE_BYTES and min(clean.size)>1:
            clean.thumbnail((max(1,clean.width//2),max(1,clean.height//2)))
            output.seek(0);output.truncate();clean.save(output,format=encoding,**options);body=output.getvalue()
        if len(body)>IMAGE_BYTES:raise ImageResourceLimit('image_preview_resource_limit')
        return body, {'PNG': 'image/png', 'JPEG': 'image/jpeg'}[encoding], clean.size
    finally:
        clean.close()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('图片元数据包含重复字段。')
        result[key] = value
    return result


class ImageStore:
    def __init__(self, directory, sid):
        self._workspace = Workspace(directory, sid)
        self.sid = sid
        self.root = self._workspace.root.parent / 'images'
        check_path(self.root)

    @contextmanager
    def _directory(self, *, create=False):
        """Pin the complete lineage before creating, listing or removing files."""
        from agentguard.core import backend
        check_path(self.root)
        with ExitStack() as stack:
            parent = None
            for path in (*reversed(self.root.parents), self.root):
                try:
                    expected = path.lstat()
                except FileNotFoundError:
                    if not create:
                        yield None
                        return
                    if os.name == 'nt' or parent is None:
                        path.mkdir()
                    else:
                        os.mkdir(path.name, mode=0o700, dir_fd=parent)
                    expected = path.lstat()
                parent = stack.enter_context(backend._opened(path, directory=True, parent=parent))
                actual = os.fstat(parent)
                if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino):
                    raise ValueError('图片目录在访问时发生变化，请重试。')
            yield parent

    def _bytes(self, path, limit):
        check_path(path)
        try:
            with self._workspace._pinned_file(path) as descriptor:
                if not 0 < os.fstat(descriptor).st_size <= limit:
                    raise ValueError('图片或元数据大小无效。')
                raw = bytearray()
                while len(raw) <= limit:
                    chunk = os.read(descriptor, min(65536, limit + 1 - len(raw)))
                    if not chunk:
                        break
                    raw.extend(chunk)
                final = os.fstat(descriptor)
                if final.st_nlink != 1 or final.st_size != len(raw) or len(raw) > limit:
                    raise ValueError('图片文件在读取时发生变化或超过限制。')
                return bytes(raw)
        except OSError:
            raise ValueError('图片文件不存在、已损坏或无法安全读取。') from None

    def _read(self, image_id):
        image_id = _image_id(image_id)
        metadata = self._bytes(self.root / (image_id + '.json'), METADATA_BYTES)
        try:
            row = json.loads(metadata.decode('utf-8'), object_pairs_hook=_unique_object)
        except (UnicodeError, ValueError, RecursionError):
            raise ValueError('图片元数据损坏，请重新上传图片。') from None
        if (type(row) is not dict or set(row) != _FIELDS or row['id'] != image_id
                or type(row['mime']) is not str or row['mime'] not in {'image/png', 'image/jpeg'}
                or any(type(row[key]) is not int or row[key] <= 0
                       for key in ('width', 'height', 'size'))
                or row['width'] * row['height'] > IMAGE_PIXELS or row['size'] > IMAGE_BYTES
                or type(row['sha256']) is not str
                or not re.fullmatch(r'[0-9a-f]{64}', row['sha256'])):
            raise ValueError('图片元数据无效或与图片编号不匹配。')
        _safe_name(row['name'])
        raw = self._bytes(self.root / (image_id + '.bin'), IMAGE_BYTES)
        if len(raw) != row['size'] or hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise ValueError('图片内容与上传记录不一致，请重新上传。')
        fmt, dimensions = _decode(raw)
        if ({'PNG': 'image/png', 'JPEG': 'image/jpeg'}.get(fmt) != row['mime']
                or dimensions != (row['width'], row['height'])):
            raise ValueError('图片格式或尺寸与上传记录不一致。')
        return row, raw

    def _inventory(self, directory):
        if directory is None:
            return []
        names = set()
        with os.scandir(self.root if os.name == 'nt' else directory) as entries:
            for entry in entries:
                names.add(entry.name)
                if len(names) > SESSION_IMAGES * 2:
                    raise ValueError('本会话图片存储超限或包含未完成文件，请检查图片目录。')
        ids = set()
        for name in names:
            match = re.fullmatch(r'(img-[0-9a-f]{24})\.(json|bin)', name)
            if not match:
                raise ValueError('图片目录包含未知文件，不能继续上传。')
            ids.add(match[1])
        if any(image_id + suffix not in names for image_id in ids
               for suffix in ('.json', '.bin')):
            raise ValueError('图片存储包含未完成的上传，请检查图片目录后重试。')
        rows = [self._read(image_id)[0] for image_id in sorted(ids)]
        if len(rows) > SESSION_IMAGES:
            raise ValueError('本会话最多20张图片。')
        return rows

    def _write(self, path, raw, created):
        check_path(path)
        with self._workspace._pinned_file(path, create=True) as descriptor:
            before = os.fstat(descriptor)
            created.append((path, (before.st_dev, before.st_ino)))
            offset = 0
            while offset < len(raw):
                written = os.write(descriptor, raw[offset:])
                if written <= 0:
                    raise OSError('图片写入中断。')
                offset += written
            os.fsync(descriptor)
            final = os.fstat(descriptor)
            if final.st_nlink != 1 or final.st_size != len(raw):
                raise ValueError('图片文件在写入时发生变化。')

    def _remove_created(self, path, identity, directory):
        from agentguard.core import backend
        check_path(path)
        opener = (backend._delete_handle(path) if os.name == 'nt'
                  else backend._opened(path, parent=directory))
        with opener as descriptor:
            info = os.fstat(descriptor)
            if ((info.st_dev, info.st_ino) != identity or info.st_nlink != 1
                    or not stat.S_ISREG(info.st_mode)
                    or getattr(info, 'st_file_attributes', 0) & 0x400):
                raise ValueError('未完成图片的文件身份发生变化，已停止清理。')
            if os.name == 'nt':
                backend._windows_mark_deleted(descriptor)
            else:
                os.unlink(path.name, dir_fd=directory)
                if os.fstat(descriptor).st_nlink != 0:
                    raise ValueError('未完成图片的清理结果无法确认。')

    def upload(self, name: str, raw: bytes) -> dict:
        if type(raw) is not bytes:raise ValueError('图片内容须为字节。')
        return self.upload_stream(name,BytesIO(raw),expected_size=len(raw),_allow_unprocessed=False)

    def _original_store(self):
        from agentguard.agent.storage import PrivateStore
        return PrivateStore(self.root.parent/'image-originals',max_bytes=8192)

    @staticmethod
    def _original_key(image_id):
        return 'original-image-'+_image_id(image_id).removeprefix('img-')+'.json'

    def _original_record(self,image_id):
        store=self._original_store();row=store.read(self._original_key(image_id))
        if (type(row) is not dict or set(row)!={'image_id','name','mime','size','sha256','view'}
                or row.get('image_id')!=image_id or type(row.get('size')) is not int or row['size']<=0
                or type(row.get('sha256')) is not str or re.fullmatch('[0-9a-f]{64}',row['sha256']) is None
                or row.get('mime') not in {'image/png','image/jpeg','image/webp','image/bmp'}
                or type(row.get('view')) is not dict or row['view'].get('id')!=image_id):
            raise ValueError('图片原件接收记录无效。')
        _safe_name(row['name']);return row

    def _unavailable(self):
        store=self._original_store();rows=[]
        for key in store.names('original-image-'):
            image_id='img-'+key.removeprefix('original-image-').removesuffix('.json')
            original=self._original_record(image_id)
            if original['view'].get('state')=='preview_unavailable':rows.append(original['view'])
        return rows

    def upload_stream(self,name,stream,*,expected_size,_allow_unprocessed=True):
        name=_safe_name(name);self._workspace.prepare()
        if type(expected_size) is not int or expected_size<1:raise ValueError('图片不能为空，需要准确的文件长度。')
        with _STORE_LOCK,self._directory(create=True) as directory:
            if len(self._inventory(directory))+len(self._unavailable())>=SESSION_IMAGES:
                raise ValueError('本会话最多20张图片。')
        image_id='img-'+secrets.token_hex(12);temporary=self._workspace.control/('image-upload-'+secrets.token_hex(12)+'.tmp')
        original_store=self._original_store();original_path=original_store.directory/(image_id+'.bin')
        identity=None;published=False;created=[];original_record_identity=None
        try:
            with self._workspace._pinned_file(temporary,create=True) as descriptor:
                info=os.fstat(descriptor);identity=(info.st_dev,info.st_ino)
                size,digest=copy_upload(stream,descriptor,expected_size)
            with self._workspace._pinned_file(temporary) as descriptor:
                with os.fdopen(descriptor,'rb',closefd=False) as original:
                    header=original.read(12);original.seek(0)
                    original_mime=('image/png' if header.startswith(b'\x89PNG\r\n\x1a\n') else
                        'image/jpeg' if header.startswith(b'\xff\xd8\xff') else
                        'image/webp' if header.startswith(b'RIFF') and header[8:12]==b'WEBP' else
                        'image/bmp' if header.startswith(b'BM') else None)
                    if original_mime is None:raise ValueError('只支持PNG、JPEG、WebP或BMP静态图片。')
                    if size>IMAGE_DECODE_BYTES:
                        body=None;row=dict(id=image_id,name=name,mime=original_mime,width=None,height=None,
                            size=size,sha256=digest,state='preview_unavailable',
                            error_code='image_decoder_input_resource_limit',original_size=size,original_sha256=digest)
                    else:
                        try:
                            body,mime,(width,height)=_canonical(original)
                            row=dict(id=image_id,name=name,mime=mime,width=width,height=height,
                                size=len(body),sha256=hashlib.sha256(body).hexdigest())
                        except ImageResourceLimit as error:
                            if not _allow_unprocessed:raise
                            body=None;row=dict(id=image_id,name=name,mime=original_mime,width=error.width,height=error.height,
                                size=size,sha256=digest,state='preview_unavailable',error_code=error.code,
                                original_size=size,original_sha256=digest)
            with _STORE_LOCK,self._directory(create=True) as directory:
                if len(self._inventory(directory))+len(self._unavailable())>=SESSION_IMAGES:
                    raise ValueError('本会话最多20张图片。')
                try:
                    if body is not None:
                        self._write(self.root/(image_id+'.bin'),body,created)
                    publish_upload(temporary,original_path);published=True
                    original_store.write(self._original_key(image_id),dict(image_id=image_id,name=name,mime=original_mime,
                        size=size,sha256=digest,view=row))
                    receipt=original_store.path(self._original_key(image_id)).stat()
                    original_record_identity=(receipt.st_dev,receipt.st_ino)
                    # The public canonical metadata is the final commit marker:
                    # a ready preview always has its complete original first.
                    if body is not None:
                        self._write(self.root/(image_id+'.json'),json.dumps(row,ensure_ascii=False,separators=(',',':')).encode(),created)
                except BaseException:
                    for path,owned in reversed(created):self._remove_created(path,owned,directory)
                    raise
            return dict(row,original_size=size,original_sha256=digest) if _allow_unprocessed else row
        except BaseException:
            if original_record_identity is not None:
                remove_upload(original_store.path(self._original_key(image_id)),original_record_identity)
            if identity is not None:remove_upload(original_path if published else temporary,identity)
            raise

    @contextmanager
    def open_original(self,image_id):
        image_id=_image_id(image_id);store=self._original_store();key=self._original_key(image_id)
        if not store.path(key).exists():
            row,_=self.read(image_id)
            with self._workspace._pinned_file(self.root/(image_id+'.bin')) as descriptor:
                with os.fdopen(descriptor,'rb',closefd=False) as stream:yield row,stream
            return
        row=self._original_record(image_id);path=store.directory/(image_id+'.bin')
        with self._workspace._pinned_file(path) as descriptor:
            before=self._workspace._signature(os.fstat(descriptor));hashed=hashlib.sha256();size=0
            while True:
                raw=os.read(descriptor,65536)
                if not raw:break
                size+=len(raw);hashed.update(raw)
            if (size!=row['size'] or hashed.hexdigest()!=row['sha256']
                    or before!=self._workspace._signature(os.fstat(descriptor))):raise ValueError('图片原件与接收记录不一致。')
            os.lseek(descriptor,0,os.SEEK_SET)
            with os.fdopen(descriptor,'rb',closefd=False) as stream:
                yield dict(id=image_id,name=row['name'],mime=row['mime'],size=size,sha256=row['sha256']),stream
            if before!=self._workspace._signature(os.fstat(descriptor)):raise ValueError('图片原件在下载时发生变化。')

    def list(self) -> list[dict]:
        with _STORE_LOCK, self._directory() as directory:
            return [*self._inventory(directory),*self._unavailable()]

    def read(self, image_id: str) -> tuple[dict, bytes]:
        _image_id(image_id)
        with _STORE_LOCK, self._directory() as directory:
            if directory is None:
                raise ValueError('本会话不存在这张图片，请重新上传。')
            return self._read(image_id)
