"""Image attachment storage boundaries using generated, local raster images."""
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re

import pytest

Image = pytest.importorskip('PIL.Image')
PngImagePlugin = pytest.importorskip('PIL.PngImagePlugin')


SID = 'chat-' + 'a' * 24


def raster(fmt='PNG', *, size=(7, 5), color='red', **options):
    stream = BytesIO()
    Image.new('RGB', size, color).save(stream, format=fmt, **options)
    return stream.getvalue()


def store_at(tmp_path, sid=SID):
    from judge_ui.chat_images import ImageStore
    return ImageStore(tmp_path, sid)


def image_root(tmp_path, sid=SID):
    return tmp_path / 'workspaces' / sid / 'images'


def metadata_file(tmp_path, item):
    return image_root(tmp_path) / (item['id'] + '.json')


def payload_file(tmp_path, item):
    paths = [path for path in image_root(tmp_path).iterdir()
             if path.name.startswith(item['id']) and path.suffix != '.json']
    assert len(paths) == 1
    return paths[0]


@pytest.mark.parametrize('fmt,name', [('PNG', '微信截图.png'), ('JPEG', 'phone.jpeg'),
                                     ('WEBP', 'image.webp'), ('BMP', 'clipboard.bmp')])
def test_store_normalizes_supported_rasters_and_roundtrips_metadata(tmp_path, fmt, name):
    store = store_at(tmp_path)
    item = store.upload(name, raster(fmt))
    assert set(item) == {'id', 'name', 'mime', 'width', 'height', 'size', 'sha256'}
    assert re.fullmatch(r'img-[0-9a-f]{24}', item['id'])
    assert (item['name'], item['width'], item['height']) == (name, 7, 5)
    actual, raw = store.read(item['id'])
    assert actual == item
    assert item['size'] == len(raw)
    assert item['sha256'] == hashlib.sha256(raw).hexdigest()
    with Image.open(BytesIO(raw)) as decoded:
        assert decoded.format in {'PNG', 'JPEG'}
        assert item['mime'] == {'PNG': 'image/png', 'JPEG': 'image/jpeg'}[decoded.format]
        assert decoded.size == (7, 5)
    assert store_at(tmp_path).list() == [item]
    from judge_ui.chat_files import Workspace
    assert Workspace(tmp_path, SID).inventory() == []


def test_store_preserves_alpha_and_removes_untrusted_metadata(tmp_path):
    stream = BytesIO()
    text = PngImagePlugin.PngInfo()
    text.add_text('Comment', 'untrusted embedded instructions')
    Image.new('RGBA', (3, 4), (20, 40, 60, 77)).save(stream, format='PNG', pnginfo=text)
    store = store_at(tmp_path)
    item = store.upload('screen.png', stream.getvalue())
    with Image.open(BytesIO(store.read(item['id'])[1])) as decoded:
        assert decoded.mode == 'RGBA'
        assert decoded.getpixel((0, 0)) == (20, 40, 60, 77)
        assert 'Comment' not in decoded.info


def test_store_applies_exif_orientation_and_strips_exif(tmp_path):
    exif = Image.Exif()
    exif[274] = 6
    exif[270] = 'private camera metadata'
    store = store_at(tmp_path)
    item = store.upload('camera.jpg', raster('JPEG', size=(9, 4), exif=exif))
    assert (item['width'], item['height']) == (4, 9)
    with Image.open(BytesIO(store.read(item['id'])[1])) as decoded:
        assert decoded.size == (4, 9)
        assert not decoded.getexif()


@pytest.mark.parametrize('name', ['../x.png', 'C:\\x.jpg', 'x/y.png', 'a.png:evil',
    '.hidden.png', 'CON.png', 'lpt9.jpg', 'x.png.', 'x.png ', 'a\x00.png',
    'a' * 101 + '.png', 'x.svg', 'x.gif', 'x.txt', 'e\u0301.png'])
def test_store_rejects_unsafe_or_unsupported_names(tmp_path, name):
    with pytest.raises(ValueError):
        store_at(tmp_path).upload(name, raster())


@pytest.mark.parametrize('raw', [b'', b'<svg xmlns="http://www.w3.org/2000/svg"/>',
    b'not an image', b'\x89PNG\r\n\x1a\n', b'x' * (5 * 1024 * 1024 + 1)],
    ids=['empty', 'svg', 'arbitrary-text', 'truncated-header', 'over-5mib'])
def test_store_rejects_invalid_or_oversized_input(tmp_path, raw):
    with pytest.raises(ValueError):
        store_at(tmp_path).upload('fake.png', raw)


def test_store_rejects_truncated_images_and_overlarge_pixel_counts(tmp_path):
    store = store_at(tmp_path)
    for raw in (raster()[:40], raster('JPEG')[:-30], raster(size=(4001, 4000))):
        with pytest.raises(ValueError):
            store.upload('broken.png', raw)
    assert store.list() == []


@pytest.mark.parametrize('fmt', ['GIF', 'PNG', 'WEBP'])
def test_store_rejects_animated_and_multiframe_images(tmp_path, fmt):
    stream = BytesIO()
    Image.new('RGB', (3, 2), 'red').save(stream, format=fmt, save_all=True,
        append_images=[Image.new('RGB', (3, 2), 'blue')], duration=100, loop=0)
    with pytest.raises(ValueError):
        store_at(tmp_path).upload('animation.png', stream.getvalue())


def test_store_does_not_trust_file_extension_and_ids_are_immutable(tmp_path):
    store = store_at(tmp_path)
    first = store.upload('screen.png', raster('JPEG'))
    original = store.read(first['id'])
    second = store.upload('screen.png', raster('PNG', color='blue'))
    assert first['mime'] == 'image/jpeg'
    assert first['id'] != second['id']
    assert store.read(first['id']) == original
    assert len(store.list()) == 2


def test_store_enforces_session_identity_and_image_id_scope(tmp_path):
    from judge_ui.chat_images import ImageStore
    store = store_at(tmp_path)
    item = store.upload('image.png', raster())
    other = store_at(tmp_path, 'chat-' + 'b' * 24)
    for image_id in (item['id'], '../' + SID + '/' + item['id'], 'img-' + 'X' * 24,
                     item['id'] + '.json', None):
        with pytest.raises(ValueError):
            other.read(image_id)
    for sid in ('../../elsewhere', SID + '/images', 'chat-' + 'A' * 24, None):
        with pytest.raises(ValueError):
            ImageStore(tmp_path, sid)


def test_store_limits_twenty_images_without_replacing_existing_payloads(tmp_path):
    store = store_at(tmp_path)
    first = store.upload('one.png', raster())
    original = store.read(first['id'])
    for _ in range(19):
        store.upload('same.png', raster())
    with pytest.raises(ValueError):
        store.upload('twenty-first.png', raster())
    assert len(store.list()) == 20
    assert store.read(first['id']) == original


def test_store_has_no_aggregate_original_byte_quota(tmp_path, monkeypatch):
    import judge_ui.chat_images as images
    store = store_at(tmp_path)
    item = store.upload('one.png', raster())
    # Legacy byte quota is no longer an intake limit; count/resource checks remain.
    monkeypatch.setattr(images, 'SESSION_BYTES', item['size'] * 2 - 1)
    second=store.upload('two.png',raster())
    assert {row['id'] for row in store.list()}=={item['id'],second['id']}


@pytest.mark.parametrize('field,value', [('id', 'img-' + 'f' * 24), ('mime', 'image/svg+xml'),
    ('mime', []), ('width', True), ('height', 0), ('width', 999), ('size', 1), ('sha256', '0' * 64),
    ('name', '../escape.png'), ('extra', 'unexpected')])
def test_store_refuses_corrupt_metadata_on_read_list_and_upload(tmp_path, field, value):
    store = store_at(tmp_path)
    item = store.upload('one.png', raster())
    changed = {**item, field: value}
    metadata_file(tmp_path, item).write_text(json.dumps(changed), encoding='utf-8')
    for operation in (lambda: store.read(item['id']), store.list,
                      lambda: store.upload('next.png', raster())):
        with pytest.raises(ValueError):
            operation()


@pytest.mark.parametrize('corruption', ['oversized', 'duplicate-field'])
def test_store_rejects_oversized_or_duplicate_key_metadata(tmp_path, corruption):
    store = store_at(tmp_path)
    item = store.upload('one.png', raster())
    encoded = json.dumps(item)
    if corruption == 'oversized':
        encoded += ' ' * 4096
    else:
        encoded = '{"id":"invalid",' + encoded[1:]
    metadata_file(tmp_path, item).write_text(encoded, encoding='utf-8')
    with pytest.raises(ValueError):
        store.read(item['id'])


@pytest.mark.parametrize('corruption', ['truncated-end', 'bad-end-checksum'])
def test_store_rejects_png_with_incomplete_or_corrupt_end_chunk(tmp_path, corruption):
    raw = raster()
    raw = raw[:-1] if corruption == 'truncated-end' else raw[:-1] + b'\x00'
    with pytest.raises(ValueError):
        store_at(tmp_path).upload('broken.png', raw)


def test_store_rejects_payload_tampering_even_when_image_still_decodes(tmp_path):
    store = store_at(tmp_path)
    item = store.upload('one.png', raster())
    payload_file(tmp_path, item).write_bytes(raster(color='blue'))
    with pytest.raises(ValueError):
        store.read(item['id'])


@pytest.mark.parametrize('orphan_name', ['img-' + 'f' * 24 + '.json',
    'img-' + 'f' * 24 + '.png', 'unrecognized.tmp'])
def test_store_does_not_ignore_incomplete_or_unknown_entries_for_capacity(tmp_path, orphan_name):
    store = store_at(tmp_path)
    store.upload('one.png', raster())
    (image_root(tmp_path) / orphan_name).write_bytes(b'{}')
    with pytest.raises(ValueError):
        store.upload('next.png', raster())


def test_store_rejects_hardlinked_payload_and_metadata(tmp_path):
    store = store_at(tmp_path)
    item = store.upload('one.png', raster())
    for path in (payload_file(tmp_path, item), metadata_file(tmp_path, item)):
        alias = tmp_path / 'alias'
        alias.hardlink_to(path)
        with pytest.raises((ValueError, PermissionError)):
            store.read(item['id'])
        alias.unlink()


def test_store_uses_bound_handles_when_payload_path_changes(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from agentguard.core import backend
    store = store_at(tmp_path)
    item = store.upload('one.png', raster())
    target = payload_file(tmp_path, item)
    saved = tmp_path / 'saved-image'
    outside = tmp_path / 'outside-image'
    outside.write_bytes(raster(color='blue'))
    original = backend._opened
    @contextmanager
    def swapped(path, **options):
        if path != target:
            with original(path, **options) as descriptor:
                yield descriptor
            return
        target.rename(saved)
        target.hardlink_to(outside)
        try:
            with original(path, **options) as descriptor:
                yield descriptor
        finally:
            target.unlink()
            saved.rename(target)
    monkeypatch.setattr(backend, '_opened', swapped)
    with pytest.raises((ValueError, PermissionError)):
        store.read(item['id'])


def test_store_removes_its_partial_files_after_interrupted_write(tmp_path, monkeypatch):
    store = store_at(tmp_path)
    first = store.upload('existing.png', raster())
    original = os.write
    calls = 0
    def interrupted(descriptor, raw):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError('synthetic interrupted metadata write')
        return original(descriptor, raw)
    with monkeypatch.context() as patch:
        patch.setattr(os, 'write', interrupted)
        with pytest.raises((ValueError, OSError)):
            store.upload('interrupted.png', raster(color='blue'))
    assert store_at(tmp_path).list() == [first]
    assert len(list(image_root(tmp_path).iterdir())) == 2


def test_missing_optional_decoder_keeps_text_importable_and_reports_upload_error(tmp_path, monkeypatch):
    import builtins
    from judge_ui.chat_files import Workspace
    store = store_at(tmp_path)
    raw = raster()
    original = builtins.__import__
    def no_pillow(name, *args, **kwargs):
        if name == 'PIL' or name.startswith('PIL.'):
            raise ImportError('synthetic optional dependency absent')
        return original(name, *args, **kwargs)
    monkeypatch.setattr(builtins, '__import__', no_pillow)
    assert Workspace(tmp_path, SID).upload('normal.txt', b'normal')['name'] == 'normal.txt'
    with pytest.raises(ValueError, match='Pillow'):
        store.upload('image.png', raw)
