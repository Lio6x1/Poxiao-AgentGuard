"""Small host-only export of public evidence. Never copy credentials/permits.

Adapted to the v6.2 session shape (``guarded``/``components``/``models``) and
to the current ``HostArtifactStore`` inventory fields.  A node that lacks a run
id or an owned artifact store is refused here rather than exported with an
invented identity; the trace head and original file stay node-level fields and
are never synthesised by this module.
"""
from dataclasses import asdict

from .sdk_audit import capture_profile, freeze_gateway


def capture_session(session, gateway):
    if getattr(session, 'guarded', None) is None:
        raise ValueError('a guarded session is required for a source export')
    runtime = session.guarded.runtime
    components = getattr(session, 'components', None)
    run_id = getattr(components, 'run_id', None)
    if type(run_id) is not str or not run_id:
        raise ValueError('session run identity is required')
    models = tuple(getattr(session, 'models', ()) or ())
    if not models:
        raise ValueError('session model facades are required')
    contract = getattr(runtime.authority, 'contract', None)
    # TaskContract is a frozen dataclass; anything else would be a different
    # host contract and is not exported as if it were one.
    if not hasattr(contract, '__dataclass_fields__'):
        raise ValueError('host task contract is required')
    value = dict(
        task=asdict(contract), run_id=run_id,
        source_snapshot=runtime.authority.ledger.export_snapshot(),
        profiles={model.facade.identity.role: capture_profile(
                      gateway, model.facade.identity.role)
                  for model in models},
        gateway_records=freeze_gateway(
            gateway, models, run_id=run_id,
            agent_id=runtime.authority.contract.agent_id))
    if hasattr(session, 'guarded'):
        value['sdk_operation_links'] = [
            dict(sdk_call_id=sdk, tool=tool, request_id=request, state=state)
            for sdk, tool, request, state in session.guarded.links()]
    declared = getattr(gateway, '_team3_transport_scope', None)
    if declared is not None:
        if declared not in {'scripted', 'synthetic_http_fixture'}:
            raise ValueError('unknown trusted experiment transport declaration')
        value['experiment_transport_scope'] = declared
    from .internal_lineage import _ObservedInput
    owners = {id(model.facade._input_observer.owner): model.facade._input_observer.owner
              for model in models
              if isinstance(model.facade._input_observer, _ObservedInput)}
    if owners:
        if len(owners) != 1:
            raise ValueError('a run has conflicting internal source observers')
        owner = next(iter(owners.values()))
        if not hasattr(owner.store, '_boundaries') or not hasattr(owner.store, 'namespace'):
            raise ValueError('native artifact store inventory unavailable')
        value['internal_lineage_inventory'] = dict(
            protocol='team3-source-audit-v2',
            namespace=list(owner.store.namespace),
            native_store_source_ids=sorted(owner.store._boundaries),
            observed_source_ids=sorted(owner.registered),
            artifact_ids=sorted(owner.saved),
            healthy=not owner.failed,
            failure_count=len(getattr(owner, 'failures', ())),
            failure_stages=sorted({row.get('stage') for row in
                                   getattr(owner, 'failures', ()) if row.get('stage')}))

    # Round-trip through the canonical JSON form so an export never carries a
    # float/infinity or a non-JSON object into evidence.
    import json
    return json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))
