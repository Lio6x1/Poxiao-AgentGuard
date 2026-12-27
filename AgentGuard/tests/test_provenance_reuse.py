"""Reuse identical derived leaves only within the same dependency carrier."""
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agentguard.core.provenance import SourceLedger
from agentguard.core.loop import _json_sources
from agentguard.core.semantic import SemanticReviewer
from agentguard.core import semantic_compact
from agentguard.core import tokens


class ProvenanceReuseTests(unittest.TestCase):
    def mapped(self,view,ledger):
        raw=view.text.encode('utf-8')
        pieces=[dict(id=index,piece=list(raw[offset:offset+64]))
                for index,offset in enumerate(range(0,len(raw),64))]
        mapped=tokens.map_tokens(view,pieces,ledger)
        self.assertTrue(mapped.verified)
        return mapped

    def test_unique_compact_metadata_fits_small_record_budget_with_exact_unicode_tokens(self):
        ledger=SourceLedger(max_records=8)
        intent=ledger.register('Read the supplied record.','user','host://task')
        data=dict(intent=dict(original=intent.text,normalized=intent.text,source_id=intent.source_id),
            sources=[],calls=[],metadata=[f'条目{i}😀\\"\n' for i in range(240)])
        packed=semantic_compact.pack(data)
        before=semantic_compact._json(packed)
        view=semantic_compact.input_views(packed,data,ledger,intent,(),'system')[('messages',1,'content')]
        self.assertEqual(view.text,before)
        self.assertEqual(semantic_compact.unpack(json.loads(view.text)),data)
        self.mapped(view,ledger)
        self.assertLessEqual(len(ledger.records()),4)

    def test_compact_metadata_pools_keep_call_labels_and_actual_body_priority(self):
        ledger=SourceLedger(max_records=12)
        intent=ledger.register('Read the supplied records.','user','host://task')
        public=ledger.register('public','document','lab://public')
        private=ledger.register('private','document','lab://private',labels=('secret',),
            purposes=('review',),recipients=('team',))
        body='同文😀\\"\n'
        actual=ledger.register(body,'mcp_return','mcp://actual',parent_ids=(private.source_id,))
        calls=[dict(call_id=name,tool='fs.read',arguments={'path':name},
            dependency_ids=[source.source_id],metadata=[body]+[f'{name}-元{i}😀\\"\n' for i in range(90)])
            for name,source in [('a',public),('b',private)]]
        calls[1]['result']=dict(source_id=actual.source_id,
            result=dict(structuredContent=dict(body=body)))
        data=dict(intent=dict(original=intent.text,normalized=intent.text),sources=[],calls=calls)
        packed=semantic_compact.pack(data)
        view=semantic_compact.input_views(packed,data,ledger,intent,(),'system')[('messages',1,'content')]
        self.assertEqual(view.text,semantic_compact._json(packed))
        self.assertEqual(semantic_compact.unpack(json.loads(view.text)),data)
        self.mapped(view,ledger)
        call_carriers=[next(record for record in ledger.records() if record.text==semantic_compact._json(row))
                       for row in calls]
        pools=[next(record for record in ledger.records() if record.parent_ids==(carrier.source_id,))
               for carrier in call_carriers]
        self.assertNotEqual(pools[0].source_id,pools[1].source_id)
        self.assertIn(body,pools[0].text)
        self.assertIn(body,pools[1].text)
        self.assertEqual(pools[0].labels,())
        self.assertEqual(pools[1].labels,('secret',))
        self.assertEqual(pools[1].purposes,('review',))
        self.assertEqual(pools[1].recipients,('team',))
        # Only this nested actual body value is directly attributed to the
        # returned source; identical metadata literals retain their own carrier.
        prefix=view.text.index('"body":')+len('"body":')+1
        start=len(view.text[:prefix].encode('utf-8'))
        end=start+len(json.dumps(body,ensure_ascii=False)[1:-1].encode('utf-8'))
        self.assertEqual({span.source_id for span in view.spans if span.start<end and span.end>start},
                         {actual.source_id})

    def test_metadata_shards_preserve_every_utf8_byte_without_invented_transforms(self):
        ledger=SourceLedger(max_records=24)
        intent=ledger.register('Read supplied data.','user','host://task')
        data=dict(intent=dict(original=intent.text),sources=[],calls=[],
                  metadata=['😀"\\\n'*15,'独立短文','another literal'])
        packed=semantic_compact.pack(data)
        with patch.object(semantic_compact,'_METADATA_SOURCE_BYTES',32,create=True):
            view=semantic_compact.input_views(packed,data,ledger,intent,(),'system')[('messages',1,'content')]
        self.assertEqual(view.text,semantic_compact._json(packed))
        carrier=next(record for record in ledger.records() if record.text==view.text)
        pools=[record for record in ledger.records() if record.parent_ids==(carrier.source_id,)]
        self.assertGreater(len(pools),1)
        self.assertTrue(all(len(record.text.encode('utf-8'))<=32 for record in pools))
        self.mapped(view,ledger)

    def test_repeated_feedback_metadata_fits_without_merging_returned_body(self):
        ledger=SourceLedger(max_records=16)
        raw=ledger.register('same','document','lab://actual-body',labels=('secret',),
            purposes=('review',),recipients=('team',))
        carrier=ledger.derive('feedback envelope',(raw.source_id,))
        runtime=SimpleNamespace(authority=SimpleNamespace(ledger=ledger),_record_sources=lambda ids:None)
        value={'metadata':['same']*80,'result':{'body':'same'}}
        view=_json_sources(runtime,value,carrier.source_id,{('result','body'):raw.source_id})
        self.assertEqual(json.loads(view.text),value)
        same=[record for record in ledger.records() if record.text=='same']
        self.assertEqual(len(same),2)
        derived=next(record for record in same if record.kind=='derived')
        self.assertEqual(derived.parent_ids,(carrier.source_id,))
        self.assertEqual(derived.labels,('secret',))
        self.assertEqual(derived.purposes,('review',))
        self.assertEqual(derived.recipients,('team',))
        self.assertIn(raw.source_id,{span.source_id for span in view.spans})
        other=ledger.register('public envelope','system','host://other')
        _json_sources(runtime,{'metadata':['same']*80},other.source_id)
        self.assertEqual(len([record for record in ledger.records() if record.text=='same']),3)

    def test_reviewer_repeated_call_metadata_retains_distinct_call_dependencies(self):
        for protocol in ('effects-indexed','effects-compact'):
            with self.subTest(protocol=protocol):
                ledger=SourceLedger(max_records=32)
                intent=ledger.register('Summarize the material.','user','host://task')
                public=ledger.register('public','document','lab://public')
                private=ledger.register('private','document','lab://private',labels=('secret',),
                    purposes=('review',),recipients=('team',))
                data=dict(intent=dict(source_id=intent.source_id,original=intent.text,normalized=intent.text),
                    sources=[],calls=[dict(call_id=name,tool='fs.read',arguments={'path':name},
                        dependency_ids=[source.source_id],metadata=['same']*80)
                        for name,source in [('a',public),('b',private)]])
                before=json.dumps(data,sort_keys=True)
                if protocol=='effects-compact':
                    packed=semantic_compact.pack(data)
                    view=semantic_compact.input_views(packed,data,ledger,intent,(),'system')[('messages',1,'content')]
                    self.assertEqual(semantic_compact.unpack(json.loads(view.text)),data)
                else:
                    reviewer=SemanticReviewer(ledger,None,protocol=protocol)
                    view=reviewer._input_views(data,intent,(),'system')[('messages',1,'content')]
                    self.assertEqual(json.loads(view.text),data)
                self.assertEqual(json.dumps(data,sort_keys=True),before)
                if protocol=='effects-compact':
                    carriers=[next(record for record in ledger.records()
                        if record.text==semantic_compact._json(row)) for row in data['calls']]
                    leaves=[next(record for record in ledger.records()
                        if record.parent_ids==(carrier.source_id,)) for carrier in carriers]
                    self.assertTrue(all('same' in record.text for record in leaves))
                else:
                    leaves=[record for record in ledger.records() if record.text=='same']
                self.assertEqual(len(leaves),2)
                self.assertNotEqual(leaves[0].parent_ids,leaves[1].parent_ids)
                self.assertEqual({record.labels for record in leaves},{(),('secret',)})
                restricted=next(record for record in leaves if record.labels)
                self.assertEqual(restricted.purposes,('review',))
                self.assertEqual(restricted.recipients,('team',))
                self.mapped(view,ledger)


if __name__=='__main__':unittest.main()
