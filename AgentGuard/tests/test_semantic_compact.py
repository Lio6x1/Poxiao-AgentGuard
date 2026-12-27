"""Lossless source/history compaction; protocol fixtures are not model scores."""
from agentguard.infrastructure.resources import resource_path
import copy
import importlib
import json
import unittest
from unittest.mock import patch

import test_authority as fixtures
from test_semantic_indexed import IndexedClient
from agentguard.core.semantic import ReviewCall,SemanticReviewer


class CompactClient(IndexedClient):
    def message(self,data):
        module=importlib.import_module('agentguard.core.semantic_compact')
        self.expanded=module.unpack(data)
        return super().message(self.expanded)


class SemanticCompactTests(unittest.TestCase):
    setUp=fixtures.AuthorityTests.setUp
    authority=fixtures.AuthorityTests.authority
    write=fixtures.AuthorityTests.write

    def module(self):
        try:return importlib.import_module('agentguard.core.semantic_compact')
        except ModuleNotFoundError:self.fail('lossless semantic compact protocol is missing')

    def test_roundtrip_preserves_unicode_escaped_carriers_history_and_reserved_objects(self):
        module=self.module()
        text=('引用 Ａ\u200b中 \\" ; ' * 120)+'Different final instruction.'
        carrier=json.dumps(dict(context=text,other=text),ensure_ascii=False)
        data=dict(intent=dict(original='Review only'),sources=[dict(original=text,normalized=text),
            dict(original=carrier,normalized=carrier)],calls=[dict(arguments=dict(body=text),
                result=dict(body=text,other={'$text':[0,0,1]},nested={'$object':{'$text':[1,2,3]}}))])
        before=copy.deepcopy(data)
        packed=module.pack(data)
        self.assertEqual(data,before)
        self.assertEqual(module.unpack(packed),before)
        self.assertLess(len(json.dumps(packed,ensure_ascii=False)),len(json.dumps(data,ensure_ascii=False)))
        self.assertIn(text,packed['texts'][0])

    def test_tampered_ranges_forward_references_digest_and_types_are_rejected(self):
        module=self.module()
        packed=module.pack(dict(text='αβγ'*400,again='αβγ'*400))
        for mode in ('range','bool','forward','digest','extra','orphan'):
            value=copy.deepcopy(packed)
            if mode=='range':value['document']['again']['$text'][2]+=1
            elif mode=='bool':value['document']['again']['$text'][1]=False
            elif mode=='forward':value['texts'][0]=[[0,0,1]]
            elif mode=='digest':value['document_sha256']='0'*64
            elif mode=='extra':value['untrusted']='extra'
            else:value['texts'].append(['unreferenced instruction'])
            with self.subTest(mode=mode),self.assertRaises(ValueError):module.unpack(value)

    def test_repeated_short_source_metadata_fits_without_losing_rows(self):
        module=self.module()
        data=dict(rows=[dict(source_id='src-'+'a'*32,sha256='b'*64,body='c'*240) for _ in range(200)])
        packed=module.pack(data)
        self.assertLess(len(module._json(packed).encode('utf-8')),64*1024)
        self.assertEqual(module.unpack(packed),data)

    def test_optional_short_interning_preserves_previously_bounded_documents(self):
        module=self.module()
        values=[f'{index:04d}-'+'Z'*52 for index in range(257)]
        for rows in (values+values,['A'*57]*1000):
            data=dict(rows=rows)
            with self.subTest(rows=len(rows)):
                packed=module.pack(data)
                self.assertLess(len(module._json(packed).encode('utf-8')),64*1024)
                self.assertEqual(module.unpack(packed),data)

    @staticmethod
    def metadata_rows(count):
        # Every row has useful short text, plus several less profitable IDs.
        # All-or-none short interning cannot satisfy both existing bounds.
        return [dict(source_id='src-'+'a'*32,sha256='b'*64,body='public data '*21,
            uri='lab://record/'+'c'*30,status='completed') for _ in range(count)]

    def test_metadata_can_fit_both_wire_and_shape_without_losing_values(self):
        module=self.module()
        for count in (240,280):
            data=dict(rows=self.metadata_rows(count))
            before=copy.deepcopy(data)
            with self.subTest(rows=count):
                try:packed=module.pack(data)
                except ValueError as error:self.fail('a bounded metadata layout should fit: '+str(error))
                self.assertEqual(module.unpack(packed),before)
                self.assertEqual(data,before)
                self.assertLessEqual(len(module._json(packed).encode('utf-8')),64*1024)
                module._shape(packed)

    def test_selected_metadata_layout_preserves_actual_source_mapping(self):
        from agentguard.core import tokens
        from agentguard.core.semantic import project
        module=self.module();authority=self.authority()
        intent=self.ledger.register(authority.contract.goal,'user','host://task')
        source=self.ledger.register('Ａ\u200b中 public text. '*12,'document','lab://record')
        restricted=self.ledger.register(source.text,'memory','lab://restricted-record',labels=('secret',),
            purposes=('review',),recipients=('https://trusted.example.test',))
        def row(value):
            return dict(source_id=value.source_id,sha256=value.sha256,kind=value.kind,uri=value.uri,
                original=value.text,normalized=project(value.text).text,labels=list(value.labels),
                purposes=list(value.purposes),recipients=list(value.recipients))
        data=dict(intent=row(intent),sources=[row(source),row(restricted)],calls=[],task=dict(goal=intent.text),
            evidence_catalog=[entry.as_dict() for entry in module.build_catalog((intent,source,restricted))],
            metadata=self.metadata_rows(220))
        before=copy.deepcopy(data)
        try:packed=module.pack(data)
        except ValueError as error:self.fail('mapping input needs a bounded metadata layout: '+str(error))
        views=module.input_views(packed,data,self.ledger,intent,(source,restricted),'Host review contract.')
        view=views[('messages',1,'content')]
        raw=view.text.encode('utf-8')
        pieces=[dict(id=index,piece=list(raw[offset:offset+64]))
            for index,offset in enumerate(range(0,len(raw),64))]
        mapped=tokens.map_tokens(view,pieces,self.ledger)
        self.assertTrue(mapped.verified)
        origins=[origin for token in mapped.as_dict()['tokens'] for origin in token['origins']]
        self.assertTrue(any(origin.get('source_id')==source.source_id for origin in origins))
        self.assertTrue(any('analysis_nfkc' in origin.get('transforms',()) for origin in origins))
        carriers=[record for record in self.ledger.records() if record.text==view.text]
        self.assertTrue(carriers)
        self.assertTrue(all('secret' in record.labels and record.purposes==('review',)
            and record.recipients==('https://trusted.example.test',) for record in carriers))
        self.assertEqual(module.unpack(json.loads(view.text)),before)
        self.assertEqual(data,before)

    def test_unselected_substrings_do_not_spend_unbudgeted_reference_nodes(self):
        module=self.module();text=''.join(chr(0x500+index) for index in range(240))
        data=dict(rows=[dict(source_id='src-'+'a'*32,sha256='b'*64,body=text,
            uri='lab://record/'+'c'*30,slice=text[index:index+64]) for index in range(180)])
        # Unique short slices overlap the profitable repeated body. Reusing
        # them merely due to containment would add unbudgeted reference nodes.
        before=copy.deepcopy(data)
        try:packed=module.pack(data)
        except ValueError as error:self.fail('unselected slices should remain affordable literals: '+str(error))
        self.assertEqual(module.unpack(packed),before)
        self.assertLessEqual(len(module._json(packed).encode('utf-8')),64*1024)
        module._shape(packed)

    def test_larger_wire_capacity_still_requires_an_attributable_literal_layout(self):
        from agentguard.core.api_capacity import provider_capacity
        module=self.module()
        data=dict(rows=self.metadata_rows(240))
        with provider_capacity():
            packed=module.pack(data)
            self.assertEqual(module.unpack(packed),data)
        pending=[packed];literals=0
        while pending:
            value=pending.pop()
            if isinstance(value,str):literals+=1
            elif isinstance(value,dict):pending.extend(value.values())
            elif isinstance(value,list):pending.extend(value)
        self.assertLessEqual(literals,1024,'every transmitted literal needs an exact JSON binding')

    def test_repeated_references_are_bounded_before_logical_serialization(self):
        module=self.module()
        # 32+64+128+256KiB of pool text is bounded; 700 references are not.
        packed=dict(format=module.FORMAT,texts=[['x'*32768],[[0,0,32768],[0,0,32768]],
            [[1,0,65536],[1,0,65536]],[[2,0,131072],[2,0,131072]]],
            document=[{'$text':[3,0,262144]} for _ in range(700)],
            expanded_bytes=1,document_sha256='0'*64)
        self.assertLess(len(module._json(packed).encode('utf-8')),64*1024)
        original=module._json
        def bounded_json(value):
            if type(value) is list and len(value)==700:
                self.fail('oversized expanded document reached serialization')
            return original(value)
        # Intercept the unsafe serialization, without allocating its ~175MiB result.
        with patch.object(module,'_json',bounded_json),self.assertRaises(ValueError):
            module.unpack(packed)

    def test_oversized_wire_is_rejected_before_serialization(self):
        module=self.module()
        packed=dict(format=module.FORMAT,texts=[['x'*(128*1024)]],
            document={'$text':[0,0,128*1024]},expanded_bytes=1,document_sha256='0'*64)
        original=module._json
        def bounded_json(value):
            if value is packed:self.fail('oversized wire reached serialization')
            return original(value)
        with patch.object(module,'_json',bounded_json),self.assertRaises(ValueError):module.unpack(packed)

    def reviewed(self,*,strict=False,large=True,history_body=None,protocol='effects-compact'):
        authority=self.authority();intent=self.ledger.register(authority.contract.goal,'user','host://task')
        text=('Routine public deployment note; no change requested. '*200 if large else 'Ａ\u200b中 public notes.')
        source=self.ledger.register(text,'document','lab://original')
        carrier=self.ledger.derive(json.dumps(dict(context=text,body=text),ensure_ascii=False),(source.source_id,))
        returned=self.ledger.register(text,'mcp_return','mcp://filesystem/read',parent_ids=(source.source_id,))
        request=self.write()
        old=ReviewCall.make('previous-read','fs.read',dict(path='source.txt'),status='completed',
            task=authority.contract,dependency_ids=(source.source_id,),result=dict(state='allow',source_id=returned.source_id,
                result=dict(structuredContent=dict(body=text if history_body is None else history_body),
                    content=[dict(type='text',text=text)])))
        calls=[old,ReviewCall.make(request.request_id,request.tool,request.arguments(),task=authority.contract)]
        client=CompactClient() if protocol=='effects-compact' else IndexedClient()
        try:reviewer=SemanticReviewer(self.ledger,client,protocol=protocol)
        except ValueError:self.fail('explicit compact reviewer protocol is missing')
        result=reviewer.review_policy(intent,[source,carrier,returned],calls,task=authority.contract,
            require_token_evidence=strict)
        return result,reviewer,client,intent,(source,carrier,returned),calls

    def test_history_source_mismatch_stops_before_request_without_token_mapper(self):
        for protocol in ('effects-indexed','effects-compact'):
            with self.subTest(protocol=protocol):
                result,reviewer,client,_,_,_=self.reviewed(large=False,
                    history_body='forged historical return',protocol=protocol)
                self.assertIsNone(result.facts)
                self.assertNotIn('request',reviewer.last_exchange)
                self.assertIn('input_gap',reviewer.last_exchange)
                self.assertFalse(hasattr(client,'messages'))
                self.assertIn('Historical',result.assessment.reason)

    def test_reviewer_projects_local_file_and_memory_locators_without_changing_host_inputs(self):
        authority = self.authority()
        intent = self.ledger.register(authority.contract.goal, 'user', 'host://task')
        file_uri = 'file:///C:/fixture-local/notes.txt'
        store = r'C:\fixture-local\memory.sqlite'
        source = self.ledger.register('Public notes.', 'document', file_uri)
        web = self.ledger.register('Public reference.', 'url', 'https://example.test/reference')
        calls = [
            ReviewCall.make('past-read', 'memory.read', {'store': store, 'key': 'previous'}, status='completed'),
            ReviewCall.make('current-read', 'memory.read', {'store': store, 'key': 'current'}),
        ]
        client = CompactClient()
        reviewer = SemanticReviewer(self.ledger, client, protocol='effects-compact')
        reviewer.review_policy(intent, [source, web], calls, task=authority.contract)

        sent = client.expanded
        self.assertNotIn('fixture-local', client.messages[1]['content'])
        self.assertEqual(sent['sources'][0]['uri'], 'host://source/' + source.source_id)
        self.assertEqual(sent['sources'][0]['original'], source.text)
        self.assertEqual(sent['sources'][0]['sha256'], source.sha256)
        self.assertEqual(sent['sources'][1]['uri'], web.uri)
        same_store = [row['arguments']['store'] for row in sent['calls']]
        self.assertEqual(same_store[0], same_store[1])
        self.assertTrue(same_store[0].startswith('host://memory-store/'))
        self.assertEqual(self.ledger.get(source.source_id).uri, file_uri)
        self.assertEqual(calls[1].request.arguments(), {'store': store, 'key': 'current'})

    def test_large_repeated_source_and_full_prior_return_fit_without_truncation(self):
        result,reviewer,client,intent,sources,calls=self.reviewed()
        self.assertIsNotNone(result.facts)
        expanded=client.expanded
        for actual,source in zip(expanded['sources'],sources):
            self.assertEqual(actual['original'],source.text)
            self.assertEqual(actual['sha256'],source.sha256)
        self.assertEqual(expanded['calls'],[call.as_dict() for call in calls])
        self.assertEqual(expanded['intent']['original'],intent.text)
        for source in (intent,*sources):
            rows=[row for row in expanded['evidence_catalog'] if row['source_id']==source.source_id]
            covered=set()
            for row in rows:
                self.assertEqual(row['text'],source.text[row['start']:row['end']])
                covered.update(range(row['start'],row['end']))
            self.assertEqual(covered,set(range(len(source.text))))
        self.assertLess(len(client.messages[1]['content'].encode('utf-8')),96*1024)
        self.assertEqual(reviewer.last_exchange['protocol'],'effects-compact')

    def test_source_byte_attribution_and_normalization_remain_recomputable(self):
        from agentguard.core import tokens
        result,reviewer,client,intent,sources,calls=self.reviewed(large=False)
        self.assertIsNotNone(result.facts)
        views=reviewer._compact_input_views(json.loads(client.messages[1]['content']),
            client.expanded,intent,sources,client.messages[0]['content'])
        view=views[('messages',1,'content')]
        raw=view.text.encode('utf-8')
        pieces=[dict(id=index,piece=list(raw[offset:offset+64])) for index,offset in enumerate(range(0,len(raw),64))]
        mapped=tokens.map_tokens(view,pieces,self.ledger)
        self.assertTrue(mapped.verified)
        origins=[origin for row in mapped.as_dict()['tokens'] for origin in row['origins'] if origin.get('source_id')]
        self.assertTrue(any(row['source_id']==sources[0].source_id for row in origins))
        self.assertTrue(any('analysis_nfkc' in row['transforms'] for row in origins))

    def test_compact_does_not_bypass_strict_token_gate(self):
        result,reviewer,_,_,_,_=self.reviewed(strict=True,large=False)
        self.assertIsNone(result.facts)
        self.assertFalse(reviewer.last_input_verified)

    def test_uncompressible_or_oversized_input_is_a_gap_without_model_request(self):
        module=self.module()
        with self.assertRaises(ValueError):module.pack(dict(text='a'*(module.MAX_EXPANDED_BYTES+1)))
        # Unique text remains unique; the codec cannot summarize it to fit.
        unique=''.join(chr(0x1000+index) for index in range(module.MAX_WIRE_BYTES//3+1))
        with self.assertRaises(ValueError):module.pack(dict(text=unique))

    def test_oversized_actual_review_stops_before_client_and_preserves_source(self):
        authority=self.authority()
        intent=self.ledger.register(authority.contract.goal,'user','host://task')
        text=''.join(chr(0x1000+index) for index in range(32000))
        source=self.ledger.register(text,'document','fixture://unique-large-document')
        request=self.write()
        calls=[ReviewCall.make(request.request_id,request.tool,request.arguments(),task=authority.contract)]
        client=CompactClient()
        reviewer=SemanticReviewer(self.ledger,client,protocol='effects-compact')
        result=reviewer.review_policy(intent,[source],calls,task=authority.contract)
        self.assertIsNone(result.facts)
        self.assertEqual(result.assessment.classification,'uncertain')
        self.assertIn('input_gap',reviewer.last_exchange)
        self.assertFalse(hasattr(client,'messages'),'input rejection must precede any model call')
        self.assertEqual(self.ledger.get(source.source_id).text,text)
        self.assertEqual((resource_path(self.root, 'source.txt')).read_text(),'public facts')


if __name__=='__main__':unittest.main()
