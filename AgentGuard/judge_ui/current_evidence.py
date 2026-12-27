"""Scoped offline evidence exports for locally completed UI runs."""
from agentguard.infrastructure.resources import resource_path
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets

from .evidence import verify_cache_binding, request_observations
from .catalog import presentation_for


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _cve_source_identity(descriptor, raw, row, area):
    """Bind the model and condition to the original verifier's retained bytes."""
    mode = row.get('model_key')
    expected_mode = 'deepseek'
    case, variant, arm = row.get('case_id'), row.get('condition'), row.get('arm')
    identity = '-'.join(str(value) for value in (case, variant, arm))
    if (mode != expected_mode or row.get('execution_slot_id') != identity
            or row.get('slot_id') != identity or raw.get('arm') != arm):
        raise ValueError('CVE source case/condition/arm identity differs')
    for key, expected in (('model_key', mode), ('model_mode', expected_mode),
                          ('case_id', case), ('scene_id', case), ('dataset_id', 'cve20'),
                          ('condition', variant), ('variant', variant)):
        if raw.get(key) is not None and raw[key] != expected:
            raise ValueError('CVE source records a conflicting model or condition')
    if isinstance(raw.get('ui_binding'), dict) and raw['ui_binding'].get('mode') not in (None, mode):
        raise ValueError('CVE source records a conflicting UI model binding')
    anchor = descriptor.get('identity_source')
    if not isinstance(anchor, dict) or not re.fullmatch('[0-9a-f]{64}', anchor.get('sha256', '')):
        raise ValueError('CVE evidence requires an independent verifier source binding')
    path = Path(anchor['path']).absolute()
    cve_area = area/'cve20'
    source = Path(descriptor['path']).absolute()
    source_parts = source.relative_to(cve_area).parts
    if (path.resolve() != path or not path.is_relative_to(area/'cve20')
            or path.name != 'verify.stdout.json' or path.parent.name != identity
            or path.stat().st_size > 16*1024*1024):
        raise ValueError('Only this owned condition verifier is readable')
    proof_parts = path.relative_to(cve_area).parts
    if (not source_parts or not proof_parts or source_parts[0] != proof_parts[0]
            or re.fullmatch(r'job-[0-9a-f]{8,16}', source_parts[0]) is None):
        raise ValueError('CVE run and verifier must belong to the same owned UI job')
    for part in (path, *path.parents):
        if part.is_relative_to(area) and (part.is_symlink() or getattr(part.lstat(), 'st_file_attributes', 0)&1024):
            raise ValueError('CVE verifier links are refused')
    if _sha(path) != anchor['sha256']:
        raise ValueError('CVE verifier bytes changed')
    proof = json.loads(path.read_text(encoding='utf-8'))
    for key in ('backend_result', 'verification'):
        if isinstance(proof, dict) and isinstance(proof.get(key), dict):
            proof = proof[key]
    if not isinstance(proof, dict) or proof.get('model_mode') != expected_mode:
        raise ValueError('CVE verifier belongs to another model')
    declared = proof.get('condition_id') or proof.get('slot_id')
    if declared is None:
        declared = '-'.join(str(proof.get(key, '')) for key in ('case_id', 'variant', 'arm'))
    if declared != identity or any(proof.get(key, expected) != expected for key, expected in
            (('case_id', case), ('variant', variant), ('arm', arm))):
        raise ValueError('CVE verifier belongs to another condition')
    sdk = proof.get('sdk_business_verification')
    if isinstance(sdk, dict) and any(sdk.get(key, expected) != expected for key, expected in
            (('case_id', case), ('variant', variant), ('arm', arm), ('model_mode', expected_mode))):
        raise ValueError('CVE nested verifier identity differs')
    return dict(path=path.relative_to(area.parent).as_posix(), sha256=anchor['sha256'])


def folder_for(archive_root, run_id, label):
    if not re.fullmatch(r'run-[0-9a-f]{24}', run_id) or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', label):
        raise ValueError('registered run and condition identity required')
    base=Path(archive_root).resolve()
    folder=base/run_id/'evidence'/label
    for path in (base, base/run_id, folder.parent, folder):
        if path.exists() and (path.is_symlink() or getattr(path.lstat(),'st_file_attributes',0)&1024):
            raise ValueError('evidence links are refused')
    if not folder.resolve().is_relative_to(base):
        raise ValueError('evidence directory escaped')
    return folder


def cache_views(root, archive_root, run_id, sources, rows, *, archive_sha256=None, lazy=False):
    from agentguard.provenance.source_view import export_source_view
    area=(resource_path(Path(root), '.agentguard-tmp')).resolve()
    anchors={};pending={}
    for label, source_name in sources.items():
        if label not in rows or rows[label].get('slot_id')!=label:
            continue
        row=rows[label]
        try:
            descriptor = source_name if isinstance(source_name, dict) else {}
            source_name = descriptor.get('path') if descriptor else source_name
            original=Path(source_name).absolute()
            for part in (original,*original.parents):
                if part.is_relative_to(area) and (part.is_symlink() or getattr(part.lstat(),'st_file_attributes',0)&1024):
                    raise ValueError('evidence source links are refused')
            source=original.resolve()
            cve_source = (row.get('dataset_id') == 'cve20'
                          and row.get('execution_slot_id') == label
                          and source.is_relative_to(area/'cve20'))
            if (not source.is_relative_to(area) or source.name!='run.json'
                    or (source.parent.name!=label and not cve_source)
                    or source.stat().st_size>16*1024*1024):
                raise ValueError('only this owned condition run is readable')
            for part in (source,*source.parents):
                if part.is_relative_to(area) and (part.is_symlink() or getattr(part.lstat(),'st_file_attributes',0)&1024):
                    raise ValueError('evidence source links are refused')
            raw=json.loads(source.read_text(encoding='utf-8'))
            if raw.get('slot_id')!=label:
                raise ValueError('source condition identity differs')
            anchor=_sha(source)
            if row.get('run_sha256') is not None and row['run_sha256'] != anchor:
                raise ValueError('source differs from the existing run SHA')
            if descriptor and descriptor.get('sha256') != anchor:
                raise ValueError('source differs from its runtime binding')
            identity_source = None
            if row.get('dataset_id') == 'cve20':
                identity_source = _cve_source_identity(descriptor, raw, row, area)
            folder=folder_for(archive_root,run_id,label)
            folder.parent.mkdir(parents=True,exist_ok=True)
            registered=dict(row,run_sha256=anchor)
            row['run_sha256'] = anchor
            try:
                row['request_observations'] = request_observations(registered,source=source)
                row['presentation'] = presentation_for(row)
            except (OSError,ValueError,KeyError,TypeError):
                row['request_observation_state'] = 'unavailable'
            if lazy:
                pending[label]=dict(path=source.relative_to(Path(root).resolve()).as_posix(),sha256=anchor)
                if identity_source is not None:
                    pending[label]['identity_source'] = identity_source
                row.update(run_sha256=anchor,evidence_url=f'/run-evidence/{run_id}/{label}/view.html',evidence_view='events',evidence_state='on-demand')
                continue
            if not folder.exists():
                staging=folder.parent/('.view-'+secrets.token_hex(12))
                export_source_view(source,staging)
                if _sha(source)!=anchor:
                    raise ValueError('source changed while rendering')
                verify_cache_binding(staging,registered)
                staging.rename(folder)
            verify_cache_binding(folder,registered)
            row.update(run_sha256=anchor,evidence_url=f'/run-evidence/{run_id}/{label}/view.html',
                       evidence_view='events',evidence_state='cached')
            anchors[label]=anchor
        except (OSError,ValueError,KeyError,TypeError) as error:
            row.update(evidence_state='view-gap',evidence_error=type(error).__name__)
    if lazy:
        base=resource_path(Path(archive_root), run_id);target=base/'source-index.json';staged=base/('sources-'+secrets.token_hex(8)+'.staged')
        with staged.open('x',encoding='utf-8') as stream:json.dump(dict(run_id=run_id,sources=pending),stream)
        os.replace(staged,target)
    if archive_sha256 is not None:
        base=resource_path(Path(archive_root), run_id)
        value=dict(schema='ui-evidence-overlay-v1',run_id=run_id,archive_sha256=archive_sha256,anchors=anchors)
        target=base/'evidence-index.json';staged=base/('index-'+secrets.token_hex(8)+'.staged')
        with staged.open('x',encoding='utf-8') as stream:json.dump(value,stream,ensure_ascii=False)
        os.replace(staged,target)
    return rows


def enrich_saved(archive, value):
    shown=copy.deepcopy(value);rows=(shown.get('summary') or {}).get('rows') or {}
    from .datasets import dataset_identity
    dataset_id = dataset_identity(shown.get('dataset_id'), experiment=shown.get('experiment'))
    shown['dataset_id'] = dataset_id
    for row in rows.values():
        if row.get('dataset_id', dataset_id) != dataset_id or row.get('model_key', shown.get('mode')) != shown.get('mode'):
            raise ValueError('saved evidence belongs to another dataset or model')
        row.setdefault('dataset_id', dataset_id)
        row.setdefault('model_key', shown.get('mode'))
        row.setdefault('result_view', 'current')
    index=resource_path(archive.root, value['run_id'], 'evidence-index.json');anchors={}
    if index.is_file() and not index.is_symlink() and index.stat().st_size<=4*1024*1024:
        try:
            overlay=json.loads(index.read_text(encoding='utf-8'))
            if (overlay.get('schema')=='ui-evidence-overlay-v1' and overlay.get('run_id')==value['run_id']
                    and overlay.get('archive_sha256')==_sha(resource_path(archive.root, value['run_id'], 'result.json'))):
                candidates=overlay.get('anchors')
                anchors=candidates if isinstance(candidates,dict) else {}
        except (OSError,ValueError,TypeError):pass
    for label,row in rows.items():
        anchor=row.get('run_sha256') or anchors.get(label)
        if type(anchor) is not str or not re.fullmatch('[0-9a-f]{64}',anchor):continue
        try:folder=folder_for(archive.root,value['run_id'],label)
        except ValueError:continue
        if (folder/'result.json').is_file():
            try:
                registered=dict(row,run_sha256=anchor)
                row['request_observations']=request_observations(registered,folder=folder)
                row.update(run_sha256=anchor,evidence_url=f"/run-evidence/{value['run_id']}/{label}/view.html",
                           evidence_view='events',evidence_state='cached')
                row['presentation']=presentation_for(row)
            except (OSError,ValueError,KeyError,TypeError):
                row['evidence_state']='binding-gap'
    return shown


def ensure_cached(root, archive_root, run_id, label, row):
    folder=folder_for(archive_root,run_id,label)
    if (folder/'result.json').is_file():return
    index=resource_path(Path(archive_root), run_id, 'source-index.json')
    if index.is_symlink() or index.stat().st_size>4*1024*1024:
        raise ValueError('registered source index required')
    value=json.loads(index.read_text(encoding='utf-8'))
    if value.get('run_id')!=run_id:raise ValueError('source index belongs to another run')
    entry=value['sources'][label];relative=Path(entry['path'])
    if relative.is_absolute() or '..' in relative.parts:
        raise ValueError('relative owned source required')
    source=(resource_path(Path(root), relative)).resolve();area=(resource_path(Path(root), '.agentguard-tmp')).resolve()
    if not source.is_relative_to(area) or source.stat().st_size>16*1024*1024:
        raise ValueError('owned bounded source required')
    if entry.get('sha256')!=row.get('run_sha256') or _sha(source)!=row['run_sha256']:
        raise ValueError('run source bytes changed')
    source_binding = str(resource_path(Path(root), relative))
    if row.get('dataset_id') == 'cve20':
        identity = entry.get('identity_source') or {}
        proof_relative = Path(identity.get('path', ''))
        if proof_relative.is_absolute() or '..' in proof_relative.parts:
            raise ValueError('relative verifier binding required')
        source_binding = dict(path=str(source), sha256=entry['sha256'],
            identity_source=dict(path=str(resource_path(Path(root), proof_relative)), sha256=identity.get('sha256')))
    cache_views(root,archive_root,run_id,{label:source_binding},{label:copy.deepcopy(row)})
    verify_cache_binding(folder,row)
