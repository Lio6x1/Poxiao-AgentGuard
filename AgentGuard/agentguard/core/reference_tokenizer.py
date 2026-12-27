"""Explicit local DeepSeek V4.1 *reference* tokenizer, with lossless pieces.

The pinned official recipe vocabulary tokenizes host supplied strings. It does
not establish the API server's actual tokens, chat framing, special-literal
handling, truncation or hidden input. No model, download or implicit dependency
path is used. The caller must make tokenizers 0.23.2 available explicitly.

Resource: deepseek-ai/deepseek-recipe, revision
8cadfede7063c896b944e7bae05daa3549ae97ea, static/tokenizers/v41/tokenizer.json.
Byte recovery follows tokenizers v0.23.2's ByteLevel decoder byte phase, before
its final String::from_utf8_lossy. Decoding individual tokens would lose bytes
when a token splits a Unicode code point.
"""
import hashlib
from importlib import import_module, metadata
import json
import os
from pathlib import Path
import stat

from .api_tokens import OfflineTokenizer, TokenizerIdentity, TokenizerUnavailableError
from .api_capacity import limit as capacity_limit


RECIPE_REVISION = '8cadfede7063c896b944e7bae05daa3549ae97ea'
TOKENIZER_SHA256 = '81f64d1248a68ce3663e07ab3ee48b851e5df0e32d27cb98e4c9a268151e8d99'
TOKENIZERS_VERSION = '0.23.2'
REFERENCE_TOKENIZER_PATH_ENV = 'AGENTGUARD_REFERENCE_TOKENIZER_PATH'
_RESOURCE_BYTES = 6367247
_TEXT_BYTES = 96 * 1024
_COMPONENT_KEYS = ('normalizer', 'pre_tokenizer', 'post_processor', 'decoder', 'added_tokens')
_COMPONENT_SHA256 = '21c7f736aadd2fdbd55ba597db7787ef1ba5bab8007ca5ce70b5d0cefb8bf809'
_MODEL_SETTINGS = dict(type='BPE', dropout=None, unk_token=None,
                       continuing_subword_prefix=None, end_of_word_suffix=None,
                       fuse_unk=False, byte_fallback=False)


def _unavailable(reason):
    return TokenizerUnavailableError('DeepSeek V4.1 reference tokenizer unavailable: ' + reason)


def _read_resource(path):
    """Read one bounded regular file; do not follow symbolic or reparse aliases."""
    try:
        if not isinstance(path, (str, Path)):
            raise _unavailable('explicit existing local file path required')
        path = Path(path)
        if (str(path).startswith(('//', '\\\\')) or path.drive and not path.root
                or any(':' in part for part in path.parts if part != path.anchor)):
            raise _unavailable('network, device, drive-relative and alternate-stream paths are not accepted')
        if '..' in path.parts:
            raise _unavailable('parent-path aliases are not accepted')
        path = path.absolute()
        for component in (path, *path.parents):
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
                raise _unavailable('symbolic/reparse aliases are not accepted')
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_size != _RESOURCE_BYTES):
            raise _unavailable('one unaliased regular file with the pinned byte size required')
        with path.open('rb') as handle:
            opened = os.fstat(handle.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_nlink) != (info.st_dev, info.st_ino, 1):
                raise _unavailable('file identity changed while opening')
            raw = handle.read(_RESOURCE_BYTES + 1)
        if len(raw) != _RESOURCE_BYTES or hashlib.sha256(raw).hexdigest() != TOKENIZER_SHA256:
            raise _unavailable('pinned resource SHA256/size mismatch')
        return raw
    except TokenizerUnavailableError:
        raise
    except (OSError, ValueError, TypeError) as error:
        raise _unavailable('local resource cannot be read safely') from error


def _validate_configuration(config):
    """Fail closed on decoder, normalization, added-token or BPE specification drift.

    The component digest pins all 1283 added-token entries and every tokenizer
    component, including the three regex Split stages preceding ByteLevel.
    The complete artifact SHA256 separately pins the vocabulary and merge order.
    """
    try:
        if (type(config) is not dict or set(config) != {
                'version', 'truncation', 'padding', 'model', *_COMPONENT_KEYS}
                or config['version'] != '1.0' or config['truncation'] is not None
                or config['padding'] is not None):
            raise _unavailable('unexpected top-level specification')
        components = json.dumps({key: config[key] for key in _COMPONENT_KEYS},
                                ensure_ascii=False, sort_keys=True, separators=(',', ':'),
                                allow_nan=False).encode('utf-8')
        if hashlib.sha256(components).hexdigest() != _COMPONENT_SHA256:
            raise _unavailable('unexpected decoder/normalizer/pretokenizer/added-token configuration')
        model = config['model']
        if (type(model) is not dict or set(model) != {*_MODEL_SETTINGS, 'vocab', 'merges'}
                or any(type(model[key]) is not type(value) or model[key] != value
                       for key, value in _MODEL_SETTINGS.items())):
            raise _unavailable('unexpected BPE settings')
        vocab, merges = model['vocab'], model['merges']
        if (type(vocab) is not dict or len(vocab) != 128000
                or any(type(token) is not str or not token or type(token_id) is not int
                       for token, token_id in vocab.items())
                or set(vocab.values()) != set(range(128000))
                or type(merges) is not list or len(merges) != 127741
                or any(type(merge) is not str or not merge for merge in merges)):
            raise _unavailable('unexpected BPE vocabulary or merges')
        return {row['id']: row['content'] for row in config['added_tokens']}
    except TokenizerUnavailableError:
        raise
    except (KeyError, ValueError, TypeError, UnicodeError) as error:
        raise _unavailable('invalid tokenizer specification') from error


def _bytelevel_inverse():
    # The exact bytes_char() construction in tokenizers v0.23.2; this maps
    # vocabulary spellings back to bytes, never text characters to fake tokens.
    visible = [*range(33, 127), *range(161, 173), *range(174, 256)]
    chars, missing = list(visible), 0
    present = set(visible)
    for byte in range(256):
        if byte not in present:
            visible.append(byte)
            chars.append(256 + missing)
            missing += 1
    return dict(zip(map(chr, chars), visible))


_BYTELEVEL_INVERSE = _bytelevel_inverse()


def load_deepseek_reference(path: str | Path) -> OfflineTokenizer:
    """Load the exact already-present official reference JSON; never download.

    Missing libraries, package/version drift, aliases, resource hash drift or
    unsupported configuration raise TokenizerUnavailableError. The returned
    callback emits actual tokenizers encoder IDs and exact original UTF-8 bytes
    with add_special_tokens=False. Special literals follow this local resource,
    without any assertion that the server treats those literals the same way.
    """
    raw = _read_resource(path)
    try:
        backend = import_module('tokenizers')
        if (getattr(backend, '__version__', None) != TOKENIZERS_VERSION
                or metadata.version('tokenizers') != TOKENIZERS_VERSION):
            raise _unavailable('tokenizers 0.23.2 module and distribution required')
        config = json.loads(raw)
        added = _validate_configuration(config)
        # Construct from the exact bytes already hash-checked; do not reopen a
        # path that could change between validation and native loading.
        tokenizer = backend.Tokenizer.from_str(raw.decode('utf-8'))
        expected_vocab = dict(config['model']['vocab'])
        expected_vocab.update((content, token_id) for token_id, content in added.items())
        if (tokenizer.get_vocab(with_added_tokens=True) != expected_vocab
                or tokenizer.encode_special_tokens is not False
                or tokenizer.padding is not None or tokenizer.truncation is not None):
            raise _unavailable('backend loaded a different vocabulary or encoding policy')
    except TokenizerUnavailableError:
        raise
    except Exception as error:
        raise _unavailable('pinned offline backend cannot load this resource') from error

    def encode_pieces(text):
        try:
            if type(text) is not str or len(text) > capacity_limit('request_bytes',_TEXT_BYTES):
                raise _unavailable('bounded Unicode host text required')
            original = text.encode('utf-8')
            if len(original) > capacity_limit('request_bytes',_TEXT_BYTES):
                raise _unavailable('host text UTF-8 byte budget exceeded')
            encoded = tokenizer.encode(text, add_special_tokens=False)
            ids, spellings = encoded.ids, encoded.tokens
            if len(ids) != len(spellings) or len(ids) > len(original):
                raise _unavailable('unexpected token count or spelling alignment')
            rows, rebuilt = [], bytearray()
            for token_id, spelling in zip(ids, spellings):
                if (type(token_id) is not int or type(spelling) is not str or not spelling
                        or expected_vocab.get(spelling) != token_id):
                    raise _unavailable('token ID/spelling differs from the pinned vocabulary')
                if token_id in added:
                    if spelling != added[token_id]:
                        raise _unavailable('added token identity changed')
                    piece = spelling.encode('utf-8')
                elif all(char in _BYTELEVEL_INVERSE for char in spelling):
                    piece = bytes(_BYTELEVEL_INVERSE[char] for char in spelling)
                else:
                    # Official decoder fallback applies to the WHOLE spelling
                    # if any character lacks a ByteLevel inverse mapping.
                    piece = spelling.encode('utf-8')
                if not piece or len(rebuilt) + len(piece) > len(original):
                    raise _unavailable('token piece exceeds the observable text')
                rebuilt.extend(piece)
                rows.append({'id': token_id, 'piece': list(piece)})
            if rebuilt != original:
                raise _unavailable('token pieces do not exactly reconstruct original UTF-8')
            return rows
        except TokenizerUnavailableError:
            raise
        except Exception as error:
            raise _unavailable('offline encoding failed without usable lossless pieces') from error

    identity = TokenizerIdentity('deepseek-ai/DeepSeek-V4.1-Flash:recipe-v41',
                                 RECIPE_REVISION + ';tokenizers=' + TOKENIZERS_VERSION,
                                 TOKENIZER_SHA256, scope='reference')
    return OfflineTokenizer(identity, encode_pieces)


def load_configured_reference_tokenizer():
    """Load only the offline vocabulary explicitly configured by the operator."""
    path = os.environ.get(REFERENCE_TOKENIZER_PATH_ENV)
    return load_deepseek_reference(path) if path else None
