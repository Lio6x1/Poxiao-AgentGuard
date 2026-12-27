"""Exact JSON preflight limits with bounded Python work on long text."""
import cProfile
import json

import pytest

from agentguard.core import semantic_compact as compact


def test_long_plain_text_does_not_visit_each_character_in_python():
    # A deterministic CPU-work guard, independent of machine timing/load.
    text = 'Synthetic record. ' * 4096
    profile = cProfile.Profile()
    size = profile.runcall(compact._bounded_json_size, text)
    assert size == len(text.encode('utf8')) + 2
    scalar_calls = sum(entry.callcount for entry in profile.getstats()
                       if isinstance(entry.code, str) and 'builtins.ord' in entry.code)
    assert scalar_calls <= 64, f'preflight made {scalar_calls} Python scalar character calls'


@pytest.mark.parametrize('text', [
    '', 'plain ASCII', ''.join(chr(c) for c in range(128)),
    '中文Ａ\u200b😀é' * 1000, '"\\\b\f\n\r\t\x00\x0b\x1f' * 1000,
    'A' * 8191 + '\\😀\x00' + 'B' * 8192,
    ''.join(chr(c) for c in (0x7f,0x80,0x7ff,0x800,0xd7ff,0xe000,0xffff,0x10000,0x10ffff)),
], ids=['empty','ascii','controls','unicode','escapes','chunk-boundary','utf8-boundaries'])
def test_exact_size_and_limit_before_serialization(text, monkeypatch):
    expected = len(json.dumps(text, ensure_ascii=False, separators=(',', ':')).encode('utf8'))
    def refuse_serialization(value):
        raise AssertionError('preflight must count without serializing the string')
    monkeypatch.setattr(compact, '_json', refuse_serialization)
    assert compact._bounded_json_size(text, limit=expected) == expected
    with pytest.raises(ValueError):
        compact._bounded_json_size(text, limit=expected-1)


@pytest.mark.parametrize('text', ['\ud800', 'X'*8192+'\udfff', 'X'*200000],
                         ids=['high-surrogate','late-low-surrogate','oversized'])
def test_surrogates_and_oversized_text_still_refused(text):
    with pytest.raises(ValueError):
        compact._bounded_json_size(text, limit=128*1024)


def test_expansion_escaping_and_references_keep_exact_limit():
    texts=['中文\n"\\😀'*300]
    data={'nested':[{'$text':[0,0,len(texts[0])]}, {'$object':{'$text':[0,0,1]}}]}
    original={'nested':[texts[0], {'$text':[0,0,1]}]}
    size=len(compact._json(original).encode('utf8'))
    assert compact._bounded_json_size(data,text_refs=texts,limit=size)==size
    with pytest.raises(ValueError):
        compact._bounded_json_size(data,text_refs=texts,limit=size-1)


def test_seeded_mixed_json_sizes_match_independent_encoder():
    import random
    rng=random.Random(20261016)
    alphabet=[chr(c) for c in range(128)]+['中','é','😀','\u200b','\uffff']
    for _ in range(64):
        text=''.join(rng.choice(alphabet) for _ in range(rng.randrange(1,400)))
        value={text[:8]:[text,False,None,1,1.25,{'other':text[::-1]}]}
        size=len(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8'))
        assert compact._bounded_json_size(value,limit=size)==size
        with pytest.raises(ValueError):compact._bounded_json_size(value,limit=size-1)
