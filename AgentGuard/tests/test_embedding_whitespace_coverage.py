"""Tokenizer offsets may omit whitespace; byte responsibility must not."""
import hashlib
import re
import pytest

from agentguard.core.embedding_provider import EmbeddingProvider,EmbeddingIdentity,covers


@pytest.mark.parametrize('text',[
    '', ' \t\r\n', ' Alpha 17\nBeta 29\n', '\u3000中文记录\n',
    '\n'+('word ' * 230)+'\r\n',
])
def test_token_windows_preserve_original_bytes_omitted_by_tokenizer(text):
    provider=object.__new__(EmbeddingProvider)
    provider.identity=EmbeddingIdentity(resource_id='synthetic-offsets',revision='fixture',files_sha256='0'*64)
    def tokenizer(value,**options):
        assert options==dict(return_offsets_mapping=True,add_special_tokens=False,truncation=False)
        return dict(offset_mapping=[match.span() for match in re.finditer(r'\S+',value)])
    provider._load=lambda:(None,tokenizer)
    rows=provider.chunk_map(text)
    assert covers(rows,text)
    assert rows[0]['byte_start']==0 and rows[-1]['byte_end']==len(text.encode('utf8'))
    assert max(row['tokens'] for row in rows)<=provider.identity.chunk_tokens
    for row in rows:
        raw=text[row['char_start']:row['char_end']].encode('utf8')
        assert row['sha256']==hashlib.sha256(raw).hexdigest()
        assert row['byte_end']-row['byte_start']==len(raw)
